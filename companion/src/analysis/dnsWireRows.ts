// Sensor-side DNS rows: identity, bound, envelope, indicators (#996). One row per shape — every
// fact the words and the envelope show: the exchange's ends, the query, the response code, the
// returned values (every one, by digest), and per address what the upload's connection records
// establish (state, gap band, reply, window basis). TTL VALUES are not identity: a cached answer
// counts its TTL down on every re-query, and each would be its own row; the row carries the range
// across the folded observations as an aggregate, like its count. Locators (`uid`, `flow_id`,
// record indexes) are never keyed.
//
// Rows are Info with no technique — every web visit is exactly this shape. A row whose lead names
// an observed contact inside the window ranks first under the import's event budget (a stronger
// basis, not a higher grade), then rows answered with an address, then the rest.
//
// Inside an import's pre-grade scope (#3727) each NEW shape is graded once as the aggregator would
// grade it (#3769), because the shape bound and the family budget both cut before the aggregator
// does: a shape a tagger rule raises takes a raised rank tier above all three, so it survives the
// bound, and its row leaves apart from the family budget (networkImport.ts grades and cuts it by
// severity). A raised shape that still folds past the bound carries its raise onto the overflow
// row. The rank is still not a grade: the aggregator grades every row itself. No scope, no grading.

import type { DnsBlock, DnsLead } from "./canonicalDns.js";
import { createCanonicalEvent, type CanonicalEventEnvelope } from "./canonicalEvent.js";
import { isIndicatorName } from "./dnsRecord.js";
import { DNS_WINDOW_SLACK_S, type DnsChain, type DnsObservations, type Lead } from "./dnsConnJoin.js";
import type { DnsObservation, DnsSource } from "./dnsWireRead.js";
import { dnsHead, dnsTags, outcomeState, sensorWords } from "./dnsWireWords.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { identityMark, keyDigest, packTags } from "./recordIdentity.js";
import { ROW_RAISE_MEMO_CHARS, createRowRaiser, worseRaise, type Raise } from "./rowRaiser.js";
import {
  foldOverflow,
  foldShape,
  newShapeSink,
  raiseShapeRank,
  rankedRows,
  type ShapeRow,
  type ShapeSink,
} from "./shapeSink.js";
import type { MappedEvent, SiemIoc } from "./siemImport.js";
import { SEVERITY_RANK } from "./stateTypes.js";

/** Distinct row shapes one import keeps; every later new shape folds into an overflow row. */
export const DNS_SHAPES_MAX = 8192;
/** The first rank of the raised tier: a shape a tagger rule raises ranks here plus its plain rank. */
export const DNS_RAISED_RANK = 3;
const DESCRIPTION_MAX = 600;
const RETURNED_ENVELOPE_MAX = 32;

export interface DnsTallyRow {
  chain: DnsChain;
  /** The TTL range across the folded observations' returned values; absent when none carried one. */
  ttl?: { min: number; max: number };
  /** The pre-grade's raise of the shape as first seen (#3769); absent outside a scope or unraised. */
  raise?: Raise;
  /**
   * A late record's probe raise the row's own words no longer earn (review of #3770): the record was
   * kept past the read bound because a rule raised it on its own, and the join text added since
   * breaks the match. The row carries it, as the overflow row carries the raises it holds.
   */
  carry?: Raise;
}

/** The retained shapes, and per source the worst raise of the raised shapes its overflow row holds. */
export interface DnsTally extends ShapeSink<DnsTallyRow> {
  overflowRaise: Map<string, Raise>;
}

const OVERFLOW_KEY = (source: string): string => `dns|${source}|overflow`;

// ───────────────────────────── identity ─────────────────────────────

const leadFacts = (l: Lead): string =>
  [
    l.address,
    l.state,
    l.band ?? "-",
    l.reply ?? "-",
    l.window.basis,
    l.sharedWithOtherNames ? "shared" : "-",
    l.alsoBefore ?? "-",
  ].join(":");

export function dnsKey(c: DnsChain): string {
  const d = c.dns;
  return [
    "dns",
    d.source,
    d.observer ? `t:${keyDigest(d.observer.name)}` : "-",
    d.client ?? "-",
    d.server ?? "-",
    d.serverPort ?? "-",
    // A valid name keys on its wire form (one row per name, not per capitalisation); an invalid
    // string is its own exact identity — the #1009 rule.
    `q${keyDigest(d.queryValid ? d.queryAscii : d.query)}`,
    d.queryValid ? "v" : "x",
    // Both the number and the name: two records with one number and different names show
    // different words, so they are two rows.
    `t${d.queryType ?? "-"}/${d.queryTypeName ?? "-"}`,
    d.ends ? `${d.ends.a}${d.ends.direction === "client → server" ? ">" : "<>"}${d.ends.b}` : "-",
    `r${d.rejected ? "rejected" : (d.rcode ?? "-")}`,
    `${d.aa ? "aa" : "-"}${d.ra ? "ra" : "-"}`,
    `o${d.ownership === "stated in the record" ? "s" : "-"}`,
    `a${d.returnedIdentity}`,
    `n${d.returnedTotal}`,
    `j${c.joinState}`,
    `l${keyDigest(c.leads.map(leadFacts).sort().join("\n"))}`,
  ].join("|");
}

// ───────────────────────────── rank ─────────────────────────────

const rankOf = (c: DnsChain): number =>
  c.leads.some((l) => l.state === "connected inside the window") ? 2 : c.joinState === "joined" ? 1 : 0;

// ───────────────────────────── tally ─────────────────────────────

// A new shape's raise, graded on the row it would map to (one record). Cached by shape key so a
// shape that keeps folding past the bound is graded once; the cache holds at most the memo's chars.
// The probe carries no envelope: the rules read the row's fields, never `canonical`, and the
// aggregator's annotators read only the process / file / remote-thread envelope a DNS row lacks —
// and building one per shape (schema parse, provenance compaction) was most of the probe's cost.
function shapeRaiser(
  grader: RowPreGrader,
): (key: string, source: string, first: DnsTallyRow) => Raise | null {
  const raiseOf = createRowRaiser(grader, { memo: false }); // every probe's mark is its own key
  const cache = new Map<string, Raise | null>();
  let cacheChars = 0;
  return (key, source, first) => {
    const hit = cache.get(key);
    if (hit !== undefined) return hit;
    const shape = { key, source, first, count: 1, firstTs: first.chain.dns.timestamp, rank: 0 };
    const raise = raiseOf(mapRow(shape, undefined, false));
    if (cacheChars + key.length <= ROW_RAISE_MEMO_CHARS) {
      cache.set(key, raise);
      cacheChars += key.length;
    }
    return raise;
  };
}

/**
 * The row one DNS record would map to on its own, without an envelope: the pre-grade probe of a
 * record past the read bound (lateRecordRaise.ts, #3770), graded exactly as a new shape is above.
 */
export function dnsProbeRow(key: string, chain: DnsChain): MappedEvent {
  const ttl = ttlRange(chain.dns);
  const first: DnsTallyRow = { chain, ...(ttl ? { ttl } : {}) };
  return mapRow(
    { key, source: chain.dns.source, first, count: 1, firstTs: chain.dns.timestamp, rank: 0 },
    undefined,
    false,
  );
}

// The TTLs the WINDOWS were read against: address values only — a CNAME's TTL bounds no lead.
function ttlRange(d: DnsObservation): { min: number; max: number } | undefined {
  let range: { min: number; max: number } | undefined;
  for (const v of d.returned)
    if (v.kind === "address" && v.ttl !== undefined)
      range = range
        ? { min: Math.min(range.min, v.ttl), max: Math.max(range.max, v.ttl) }
        : { min: v.ttl, max: v.ttl };
  return range;
}

const outranks = (a: Raise, b: Raise | null | undefined): boolean =>
  !b || SEVERITY_RANK[a.severity] < SEVERITY_RANK[b.severity];

// A late record whose joined shape is already retained (review of #3770): the retained row now holds
// a record a rule raised on its own, so it carries that raise and takes the raised tier.
function carryProbe(sink: DnsTally, row: ShapeRow<DnsTallyRow>, probe: Raise, plainRank: number): void {
  const first = row.first!;
  if (!outranks(probe, first.raise)) return;
  const raise = worseRaise(first.raise, probe);
  row.first = { ...first, raise, carry: raise };
  raiseShapeRank(sink, row.key, DNS_RAISED_RANK + Math.max(plainRank, row.rank % DNS_RAISED_RANK));
}

/**
 * Fold every joined chain into row shapes, then mint each retained row's query indicator against
 * its key so the domain IOC's provenance names the row. Minting per RETAINED row (not per chain)
 * keeps one name queried by ten thousand clients from appending ten thousand keys one by one.
 * Records past the retained bound join their source's overflow row: counted, never joined (a
 * record a rule raises is kept instead, lateRecordRaise.ts, #3770).
 */
export function tallyDnsChains(
  obs: DnsObservations,
  chains: DnsChain[],
  iocSink: Map<string, SiemIoc>,
  grader: RowPreGrader | undefined = currentImportPreGrader(),
): DnsTally {
  const sink: DnsTally = {
    ...newShapeSink<DnsTallyRow>(DNS_SHAPES_MAX, 2 * DNS_RAISED_RANK, OVERFLOW_KEY),
    overflowRaise: new Map(),
  };
  const raiseOf = grader ? shapeRaiser(grader) : undefined;
  const lateRaises = obs.late?.keptRaises((o) => o.locator);
  for (const chain of chains) {
    const key = dnsKey(chain);
    const ttl = ttlRange(chain.dns);
    const existing = sink.rows.get(key);
    if (existing?.first) {
      // A repeat of a retained shape: the TTL range is an aggregate, widened on every fold.
      if (ttl)
        existing.first = {
          ...existing.first,
          ttl: existing.first.ttl
            ? {
                min: Math.min(existing.first.ttl.min, ttl.min),
                max: Math.max(existing.first.ttl.max, ttl.max),
              }
            : ttl,
        };
    }
    const source = chain.dns.source;
    const probe = lateRaises?.get(chain.dns.locator);
    if (existing?.first && probe) carryProbe(sink, existing, probe, rankOf(chain));
    const first: DnsTallyRow = { chain, ...(ttl ? { ttl } : {}) };
    const graded = existing || !raiseOf ? null : raiseOf(key, source, first);
    const carry = probe && !existing && outranks(probe, graded) ? probe : undefined;
    const raise = carry ? worseRaise(graded ?? undefined, carry) : graded;
    const folded = foldShape(sink, {
      key,
      source,
      ts: chain.dns.timestamp,
      first: raise ? { ...first, raise, ...(carry ? { carry: raise } : {}) } : first,
      rank: (raise ? DNS_RAISED_RANK : 0) + rankOf(chain),
    });
    // A raised shape that folded (itself, or evicted by a higher raised tier) must not fold silently.
    const lost = folded?.first?.raise;
    if (folded && lost)
      sink.overflowRaise.set(folded.source, worseRaise(sink.overflowRaise.get(folded.source), lost));
  }
  for (const [source, over] of obs.dnsOverflow) foldOverflow(sink, source, over.firstTs, over.count);
  // Late raised records that did not fit the kept list carry their raise onto the overflow row (#3770).
  for (const [source, raise] of obs.late?.overflowRaise ?? [])
    sink.overflowRaise.set(source, worseRaise(sink.overflowRaise.get(source), raise));
  const keysByIoc = new Map<string, { ioc: SiemIoc; keys: string[] }>();
  for (const row of sink.rows.values()) {
    const d = row.first?.chain.dns;
    if (!d || !isIndicatorName(d.query)) continue;
    const value = d.queryAscii;
    const entry =
      keysByIoc.get(value) ?? keysByIoc.set(value, { ioc: { type: "domain", value }, keys: [] }).get(value)!;
    entry.keys.push(row.key);
  }
  for (const { ioc, keys } of keysByIoc.values()) {
    const id = `${ioc.type}:${ioc.value.toLowerCase()}`;
    const existing = iocSink.get(id);
    const known = new Set(existing?.sourceAggKeys ?? []);
    const merged = [...(existing?.sourceAggKeys ?? []), ...keys.filter((k) => !known.has(k))];
    iocSink.set(id, { ...(existing ?? ioc), sourceAggKeys: merged });
  }
  return sink;
}

// ───────────────────────────── envelope ─────────────────────────────

/** Reused by siemDnsConnJoin.ts (#996) to build the same DnsLead shape for the endpoint vantage. */
export const leadBlock = (l: Lead): DnsLead => ({
  address: l.address,
  state: l.state,
  ...(l.band ? { band: l.band } : {}),
  ...(l.reply ? { reply: l.reply } : {}),
  window: { basis: l.window.basis, seconds: l.window.seconds, slackSeconds: DNS_WINDOW_SLACK_S },
  ...(l.sharedWithOtherNames ? { sharedWithOtherNames: true } : {}),
  ...(l.alsoBefore ? { alsoBefore: l.alsoBefore } : {}),
});

function dnsBlock(row: DnsTallyRow, count: number): DnsBlock {
  const { chain, ttl } = row;
  const d = chain.dns;
  return {
    query: d.queryAscii || d.query.slice(0, 253),
    queryValid: d.queryValid,
    indicator: isIndicatorName(d.query),
    ...(d.queryType !== undefined ? { queryType: d.queryType } : {}),
    state: outcomeState(d),
    returned: d.returned.slice(0, RETURNED_ENVELOPE_MAX).map((v) => ({
      ...(v.type !== undefined ? { type: v.type } : {}),
      value: v.value,
      kind: v.kind,
      ...(v.owner ? { owner: v.owner } : {}),
    })),
    ownership: d.ownership,
    vantage: "sensor",
    ...(d.client ? { client: d.client } : {}),
    ...(d.server ? { server: d.server } : {}),
    ...(d.observer ? { sensor: d.observer.name } : {}),
    ...(d.rcode ? { rcode: d.rcode } : {}),
    flags: {
      ...(d.aa !== undefined ? { aa: d.aa } : {}),
      ...(d.ra !== undefined ? { ra: d.ra } : {}),
      ...(d.rejected !== undefined ? { rejected: d.rejected } : {}),
    },
    anchor: d.anchor,
    ...(ttl ? { ttl } : {}),
    returnedTotal: d.returnedTotal,
    joinState: chain.joinState,
    leads: chain.leads.map(leadBlock),
    records: count,
  };
}

function envelopeOf(t: ShapeRow<DnsTallyRow>): CanonicalEventEnvelope {
  const ts = t.firstTs;
  if (t.overflow || !t.first) {
    return createCanonicalEvent({
      event: { category: "network", type: "dns" },
      dns: {
        query: "",
        queryValid: false,
        indicator: false,
        state: "folded",
        returned: [],
        ownership: "not in this record",
        vantage: "sensor",
        folded: true,
        records: t.count,
      },
      time: { observed: ts, normalized: ts },
      evidence: { rawRecords: [{ source: t.source, locator: t.key }] },
      producer: { importer: "network", parserVersion: "1", mappingVersion: "dns-wire-v1" },
    });
  }
  const { chain } = t.first;
  const d = chain.dns;
  const rawRecords = [
    { source: d.source, locator: d.locator, ...(d.recordId ? { recordId: d.recordId } : {}) },
    // #1220: the SEPARATE query record dns.id+flow_id pairing recovered this answer's question
    // from — attached so the analyst can hop from the row to the query line, not just read the
    // "dns.id+flow_id pairing" provenance string with nothing to point at.
    ...(d.pairedQueryLocator ? [{ source: d.source, locator: d.pairedQueryLocator }] : []),
    ...chain.leads.flatMap((l) =>
      l.connection
        ? [
            {
              source: l.connection.source,
              locator: l.connection.locator,
              ...(l.connection.recordId ? { recordId: l.connection.recordId } : {}),
            },
          ]
        : [],
    ),
  ];
  const locatorMap: Record<string, string> = {};
  if (d.pairedQueryLocator) locatorMap["dns.query"] = d.pairedQueryLocator;
  chain.leads.forEach((l, i) => {
    if (l.connection) locatorMap[`dns.leads.${i}`] = l.connection.locator;
  });
  const seen = new Set<string>();
  return createCanonicalEvent({
    event: {
      category: "network",
      type: "dns",
      ...(d.queryTypeName ? { action: d.queryTypeName.toLowerCase() } : {}),
      ...(d.rcode ? { outcome: d.rcode } : {}),
    },
    ...(d.client ? { actor: { kind: "network", address: d.client } } : {}),
    ...(d.server
      ? { target: { kind: "network", address: d.server, ...(d.serverPort ? { port: d.serverPort } : {}) } }
      : {}),
    network: {
      ...(d.client ? { source: { address: d.client, provenance: "edge-observed" } } : {}),
      ...(d.server
        ? { destination: { address: d.server, ...(d.serverPort ? { port: d.serverPort } : {}) } }
        : {}),
      protocol: "dns",
    },
    dns: dnsBlock(t.first, t.count),
    time: { observed: ts, normalized: ts },
    evidence: {
      rawRecords: rawRecords.filter((r) => (seen.has(r.locator) ? false : (seen.add(r.locator), true))),
    },
    producer: { importer: "network", parserVersion: "1", mappingVersion: "dns-wire-v1" },
    rawFieldMap: {
      ...(d.queryField ? { "dns.query": [d.queryField] } : {}),
      "time.observed": [d.source === "zeek-dns" ? "ts" : "timestamp"],
    },
    locatorMap,
  });
}

// ───────────────────────────── rows ─────────────────────────────

const sourcesOf = (source: DnsSource | string): string[] => [source.startsWith("zeek") ? "Zeek" : "Suricata"];

function mapRow(t: ShapeRow<DnsTallyRow>, overflowRaise?: Raise, envelope = true): MappedEvent {
  const mark = identityMark(t.key);
  const n = t.count;
  const tail = ` — ${n} record${n === 1 ? "" : "s"}`;
  if (t.overflow || !t.first)
    return {
      timestamp: t.firstTs,
      description: `[overflow: ${n} DNS record${n === 1 ? "" : "s"} beyond the retained bounds folded; none shown]${mark}`,
      severity: "Info",
      mitre: [],
      // The raise of the raised shapes it holds (#3769): its words show none, so no rule re-finds it.
      ...(overflowRaise ? { ...overflowRaise, mitre: [...overflowRaise.mitre] } : {}),
      canonical: envelopeOf(t),
      aggKey: t.key,
      sources: sourcesOf(t.source),
      origin: "wire",
    };
  const { chain, ttl } = t.first;
  const d = chain.dns;
  const head = dnsHead(d);
  const sensor = sensorWords(d);
  const room = DESCRIPTION_MAX - mark.length - head.length - sensor.length - tail.length;
  return {
    timestamp: t.firstTs,
    description: `${head}${packTags(dnsTags(chain, ttl), Math.max(0, room))}${sensor}${tail}${mark}`,
    severity: "Info",
    mitre: [],
    ...(t.first.carry ? { ...t.first.carry, mitre: [...t.first.carry.mitre] } : {}),
    ...(envelope ? { canonical: envelopeOf(t) } : {}),
    aggKey: t.key,
    sources: sourcesOf(d.source),
    origin: "wire",
    ...(d.client ? { srcIp: d.client } : {}),
    ...(d.server ? { dstIp: d.server } : {}),
    ...(d.serverPort ? { port: d.serverPort } : {}),
  };
}

export interface DnsRows {
  /** Rows a tagger rule raises (#3769): outside the family budget, bounded by DNS_SHAPES_MAX. */
  raised: MappedEvent[];
  /** The rest: in-window contacts first, then answered rows, then the most seen — up to `budget`. */
  ranked: MappedEvent[];
}

export function mapDnsRows(sink: DnsTally, budget: number): DnsRows {
  const isRaised = (t: ShapeRow<DnsTallyRow>): boolean =>
    t.overflow ? sink.overflowRaise.has(t.source) : t.rank >= DNS_RAISED_RANK;
  const all = rankedRows(sink, sink.rows.size);
  const toRow = (t: ShapeRow<DnsTallyRow>): MappedEvent =>
    mapRow(t, t.overflow ? sink.overflowRaise.get(t.source) : undefined);
  return {
    raised: all.filter(isRaised).map(toRow),
    ranked: all
      .filter((t) => !isRaised(t))
      .slice(0, budget)
      .map(toRow),
  };
}
