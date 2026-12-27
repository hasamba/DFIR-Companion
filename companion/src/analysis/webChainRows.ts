// Web request rows and transfer rows: identity, bound, envelope, indicators (#993). The shape of
// a row is EVERYTHING its words and envelope show — a digest over the whole `web` / `transfer`
// block with the locators and the count removed — so two rows with different chains are two rows
// and two records of one chain fold into one (the spec's "a chain row aggregates only with an
// identical chain"). Locators (uid, depth, fuid, flow_id, tx_id, stream_id) are never keyed.
//
// The row is bounded the way TLS rows are (tlsSession.ts): shapes past WEB_SHAPES_MAX fold into
// one overflow row per kind and source that shows no shape; under the import's event budget the
// rows that name a file identity come first, then graded rows, then the most seen.
//
// Grading reuses the combined-log path (#930 item 3): an attack pattern or a secret in a
// Zeek-seen target grades exactly as it would in an Apache line. Everything else is Info and
// carries no technique — a request proves nothing on its own.

import type { Severity } from "./stateTypes.js";
import type { CoverageKind } from "./canonicalWeb.js";
import { createCanonicalEvent, type CanonicalEventEnvelope } from "./canonicalEvent.js";
import { addIoc, mergeRowIocs, type MappedEvent, type SiemIoc } from "./siemImport.js";
import { identityMark, keyDigest, packTags, showToken } from "./recordIdentity.js";
import { inspectRequestFields, type RequestInspection } from "./webRequestDecode.js";
import { fitShownSlots } from "./webShownMatch.js";
import { secretSpillSignal } from "./secretSpillRules.js";
import {
  coverageOf,
  isFileIdentity,
  WEB_BODIES_MAX,
  type BodyHop,
  type RequestChain,
  type TransferChain,
  type WebObservations,
} from "./webChainJoin.js";
import {
  bodyFacts,
  requestHead,
  requestTags,
  type RequestTagGroups,
  targetView,
  transferBlock,
  transferHead,
  transferTags,
  webBlock,
} from "./webChainWords.js";
import { isIP } from "node:net";
import { readTarget } from "./webRecordFields.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { createShapeRaiser, outranks, worseRaise, type Raise, type ShapeRaiser } from "./rowRaiser.js";

/** Distinct row shapes one import keeps per kind; every later new shape folds into an overflow row. */
export const WEB_SHAPES_MAX = 8192;
/** The first rank of the raised tier: a shape a tagger rule raises ranks here plus its plain rank. */
const RAISED_RANK = 3;
const DESCRIPTION_MAX = 600;
const ATTACK_SLOT_MAX = 120;

type Kind = "web" | "transfer";
type Source = RequestChain["req"]["source"] | TransferChain["xfer"]["source"];

export interface WebTally {
  kind: Kind;
  source: Source;
  first?: RequestChain | TransferChain;
  /** The first request's inspection (attack / spill), computed once and reused by key and words. */
  inspection?: Inspection;
  count: number;
  firstTs: string;
  key: string;
  /** Rows carrying a digest that names a file rank first under the budget. */
  namesFile: boolean;
  graded: boolean;
  overflow?: boolean;
  /** The pre-grade's raise (#3770): of the shape, or the worst of the raised shapes an overflow row holds. */
  raise?: Raise;
  /**
   * A late record's probe raise the row's own words no longer earn (review of #3770): the probe was
   * a solo join ("not among the records read"), and the partner it joined since breaks the match.
   */
  carry?: Raise;
}

// ───────────────────────────── identity ─────────────────────────────

const stableJson = (v: unknown): string =>
  JSON.stringify(v, (_k, val) =>
    val && typeof val === "object" && !Array.isArray(val)
      ? Object.fromEntries(
          Object.entries(val as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : 1)),
        )
      : val,
  );

// The block with its locators and count stripped: what is left is every fact the row shows. A
// body hop's `id` is its identifier (a fuid, a flow|tx) — a locator like `locator.uid`, never a
// fact of the row; the hop's direction, state and transfer facts stay.
function stripLocators(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stripLocators);
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    const hop = "direction" in o && "state" in o;
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(o)) {
      if (k === "locator" || k === "records" || (hop && k === "id")) continue;
      out[k] = stripLocators(val);
    }
    return out;
  }
  return v;
}

const sensorSeg = (o: { observer?: { name: string } }): string =>
  o.observer ? `t:${keyDigest(o.observer.name)}` : "-";

// A response body is read against this row's status (a 206 makes it a range); a request body
// (an upload) never is.
const hopCoverage = (c: RequestChain) => (hop: BodyHop) =>
  hop.transfer ? coverageOf(hop.transfer, hop.direction === "request" ? undefined : c.req.status) : undefined;

interface Inspection {
  attack: RequestInspection | null;
  spillFamilies: string[];
  spillMitre: string[];
}

function inspect(c: RequestChain): Inspection {
  const r = c.req;
  const { inspection, decodedTarget, decodedReferer } = inspectRequestFields({
    target: r.target,
    referer: r.referrer,
    ua: r.userAgent,
  });
  const spill = secretSpillSignal(`${r.target} ${r.referrer} ${decodedTarget} ${decodedReferer}`);
  return { attack: inspection, spillFamilies: spill?.families ?? [], spillMitre: spill?.mitre ?? [] };
}

export function requestKey(c: RequestChain, insp: Inspection = inspect(c)): string {
  const r = c.req;
  const { attack, spillFamilies } = insp;
  // The block shows WEB_BODIES_MAX bodies; the identity covers every body the record named.
  const cov = hopCoverage(c);
  const facts = keyDigest(
    stableJson(
      stripLocators({
        block: webBlock(c, cov, 1),
        tail: c.bodies.slice(WEB_BODIES_MAX).map((h) => bodyFacts(h, cov(h))),
      }),
    ),
  );
  return [
    "web",
    r.source,
    sensorSeg(r),
    r.src ?? "-",
    r.dst ?? "-",
    r.port ?? "-",
    r.method,
    r.status ?? "-",
    attack ? `attack:${attack.families.join(",")}:${attack.digest}` : "-",
    spillFamilies.length ? `spill:${spillFamilies.join(",")}` : "-",
    `f:${facts}`,
  ].join("|");
}

export function transferKey(c: TransferChain): string {
  const x = c.xfer;
  const facts = keyDigest(stableJson(stripLocators(transferBlock(c, 1))));
  return ["xfer", x.source, sensorSeg(x), x.over ?? "-", c.coverage, `f:${facts}`].join("|");
}

const OVERFLOW_KEY = (kind: Kind, source: Source): string => `${kind}|${source}|overflow`;

// ───────────────────────────── indicators ─────────────────────────────

function requestIocs(c: RequestChain, sink: Map<string, SiemIoc>): void {
  const r = c.req;
  const view = targetView(r);
  // The destination host the client named — an address is an ip, a name a domain (the
  // combined-log rule). A CONNECT names a tunnel target the same way.
  const host = view.host;
  const bare = host.startsWith("[") ? host.slice(1, -1) : host;
  if (bare && isIP(bare)) addIoc(sink, "ip", bare);
  else if (host) addIoc(sink, "domain", host);
  if (view.reading.form === "absolute" && /^https?:\/\//i.test(r.target))
    addIoc(sink, "url", r.target.slice(0, 300));
  // A Referer is a claim the client makes: a named host is a domain indicator, an address is not,
  // and a Referer carrying a query string is kept whole as the secret-leak surface (#933 item 1).
  if (r.referrer) {
    const ref = r.referrer;
    const refHost = readHostOf(ref);
    if (
      refHost &&
      !isIP(refHost.startsWith("[") ? refHost.slice(1, -1) : refHost) &&
      !refHost.startsWith("[")
    )
      addIoc(sink, "domain", refHost);
    if (/^https?:\/\//i.test(ref) && ref.includes("?")) addIoc(sink, "url", ref.slice(0, 300));
  }
}

const readHostOf = (url: string): string => readTarget("GET", url).host;

function transferIocs(c: TransferChain, sink: Map<string, SiemIoc>): void {
  const x = c.xfer;
  // A Suricata fileinfo carries its request inline: the host it names is an indicator by the
  // same whole-authority rule as a request row's, and an absolute URL is a url indicator.
  if (x.inlineRequest) {
    const view = targetView({ ...x.inlineRequest, referrer: "", userAgent: "" } as RequestChain["req"]);
    const bare = view.host.startsWith("[") ? view.host.slice(1, -1) : view.host;
    if (bare && isIP(bare)) addIoc(sink, "ip", bare);
    else if (view.host) addIoc(sink, "domain", view.host);
    if (view.reading.form === "absolute" && /^https?:\/\//i.test(x.inlineRequest.target))
      addIoc(sink, "url", x.inlineRequest.target.slice(0, 300));
  }
  // A digest is a hash indicator only when it names the whole object (webChainJoin.ts coverage):
  // a partial digest matches no file anywhere and would be a false identity.
  if (isFileIdentity(c.coverage)) {
    if (x.sha256) addIoc(sink, "hash", x.sha256);
    if (x.md5) addIoc(sink, "hash", x.md5);
    if (x.sha1) addIoc(sink, "hash", x.sha1);
  }
  const name = x.filename?.trim();
  if (name && name !== "-" && name.length > 1) addIoc(sink, "file", name.slice(0, 300));
}

// ───────────────────────────── tally ─────────────────────────────

interface Shape {
  key: string;
  kind: Kind;
  source: Source;
  ts: string;
  first: RequestChain | TransferChain;
  namesFile: boolean;
  graded: boolean;
  inspection?: Inspection;
  /** The raise a late record's probe earned (lateRecordRaise.ts); absent for a record read in bound. */
  probe?: Raise;
}

const priority = (t: { namesFile: boolean; graded: boolean }): number => (t.namesFile ? 2 : t.graded ? 1 : 0);

/**
 * The row shapes of one kind, with the retained keys bucketed by rank for O(1) eviction: the three
 * plain ranks, then the same three raised by a tagger rule (#3770).
 */
export interface WebSink {
  rows: Map<string, WebTally>;
  byPriority: Set<string>[];
}

export const newWebSink = (): WebSink => ({
  rows: new Map(),
  byPriority: Array.from({ length: 2 * RAISED_RANK }, () => new Set<string>()),
});

function foldOverflow(sink: WebSink, kind: Kind, source: Source, ts: string, n: number, raise?: Raise): void {
  const ok = OVERFLOW_KEY(kind, source);
  const over = sink.rows.get(ok);
  if (over) {
    over.count += n;
    if (ts && (!over.firstTs || ts < over.firstTs)) over.firstTs = ts;
    if (raise) over.raise = worseRaise(over.raise, raise);
  } else
    sink.rows.set(ok, {
      kind,
      source,
      count: n,
      firstTs: ts,
      key: ok,
      namesFile: false,
      graded: false,
      overflow: true,
      ...(raise ? { raise: worseRaise(undefined, raise) } : {}),
    });
}

// One sink per kind, each bounded at WEB_SHAPES_MAX distinct shapes. A new shape past the bound
// folds into the kind's overflow row — unless it outranks a retained lower shape (a body with a
// file identity, a graded request), in which case the lowest-ranked retained shape is the one that
// folds: upload order cannot hide the chain evidence behind a wall of plain requests. Overflow
// rows do not count against the bound. Inside a pre-grade scope (#3770) a new shape is graded once,
// on the row it would map to; a raised shape takes the raised tier, and a raised shape that still
// folds carries its raise onto the overflow row.
function fold(sink: WebSink, shape: Shape, raiser?: ShapeRaiser): void {
  const { key, kind, source, ts, first, namesFile, graded, inspection, probe } = shape;
  const existing = sink.rows.get(key);
  if (existing) {
    existing.count += 1;
    if (ts && (!existing.firstTs || ts < existing.firstTs)) existing.firstTs = ts;
    if (probe) carryProbe(sink, existing, probe);
    return;
  }
  const own = raiser?.raise(key, () => mapRow(probeTally(shape), false)) ?? undefined;
  const carry = probe && outranks(probe, own) ? worseRaise(own, probe) : undefined;
  const raise = carry ?? own;
  const rank = priority(shape) + (raise ? RAISED_RANK : 0);
  const retained = sink.byPriority.reduce((n, set) => n + set.size, 0);
  if (retained >= WEB_SHAPES_MAX) {
    const lower = sink.byPriority.findIndex((set, i) => i < rank && set.size > 0);
    if (lower < 0) {
      foldOverflow(sink, kind, source, ts, 1, raise);
      return;
    }
    const victimKey = sink.byPriority[lower].values().next().value as string;
    const victim = sink.rows.get(victimKey)!;
    sink.byPriority[lower].delete(victimKey);
    sink.rows.delete(victimKey);
    foldOverflow(sink, victim.kind, victim.source, victim.firstTs, victim.count, victim.raise);
  }
  sink.rows.set(key, {
    kind,
    source,
    first,
    ...(inspection ? { inspection } : {}),
    count: 1,
    firstTs: ts,
    key,
    namesFile,
    graded,
    ...(raise ? { raise } : {}),
    ...(carry ? { carry } : {}),
  });
  sink.byPriority[rank].add(key);
}

// A late record whose joined shape is already retained (review of #3770): the row now holds a record
// a rule raised on its own, so it carries that raise and moves up into the raised tier.
function carryProbe(sink: WebSink, row: WebTally, probe: Raise): void {
  if (!outranks(probe, row.raise)) return;
  const from = priority(row) + (row.raise ? RAISED_RANK : 0);
  row.raise = row.carry = worseRaise(row.raise, probe);
  sink.byPriority[from].delete(row.key);
  sink.byPriority[priority(row) + RAISED_RANK].add(row.key);
}

/**
 * Fold every joined chain into row shapes, minting each chain's indicators against its row key so
 * the hash IOC's provenance names the transfer row (extractedFrom). Records past the retained
 * bound (WebObservations overflow) join their source's overflow row: counted, never joined (a record
 * a rule raises is kept instead, lateRecordRaise.ts, #3770).
 */
export function tallyWebChains(
  obs: WebObservations,
  joined: { requests: RequestChain[]; transfers: TransferChain[] },
  iocSink: Map<string, SiemIoc>,
  grader: RowPreGrader | undefined = currentImportPreGrader(),
): { requests: WebSink; transfers: WebSink } {
  // Request shapes are bounded by the read bound (WEB_OBSERVATIONS_MAX a kind), so no grading cap.
  const raiser = grader ? createShapeRaiser(grader) : undefined;
  const requests = newWebSink();
  const transfers = newWebSink();
  // Each kept late record's probe raise, carried through the join (review of #3770).
  const lateRequests = obs.lateRequests?.keptRaises((o) => o.locator);
  const lateTransfers = obs.lateTransfers?.keptRaises((o) => o.locator);
  for (const c of joined.requests) {
    const shape = withProbe(requestShape(c), lateRequests?.get(c.req.locator));
    const rowIocs = new Map<string, SiemIoc>();
    requestIocs(c, rowIocs);
    mergeRowIocs(iocSink, rowIocs, shape.key);
    fold(requests, shape, raiser);
  }
  for (const c of joined.transfers) {
    const shape = withProbe(transferShape(c), lateTransfers?.get(c.xfer.locator));
    const rowIocs = new Map<string, SiemIoc>();
    transferIocs(c, rowIocs);
    mergeRowIocs(iocSink, rowIocs, shape.key);
    fold(transfers, shape, raiser);
  }
  // Late raised records that did not fit the kept list carry their raise onto the overflow row (#3770).
  for (const [source, n] of obs.requestsOverflow)
    foldOverflow(requests, "web", source, "", n, obs.lateRequests?.overflowRaise.get(source));
  for (const [source, n] of obs.transfersOverflow)
    foldOverflow(transfers, "transfer", source, "", n, obs.lateTransfers?.overflowRaise.get(source));
  return { requests, transfers };
}

const withProbe = (shape: Shape, probe: Raise | undefined): Shape => (probe ? { ...shape, probe } : shape);

const hasDigest = (x: { sha256?: string; md5?: string; sha1?: string }): boolean =>
  !!(x.sha256 || x.md5 || x.sha1);

function requestShape(c: RequestChain): Shape {
  const inspection = inspect(c);
  const cov = hopCoverage(c);
  const namesFile = c.bodies.some((h) => {
    const coverage = cov(h);
    return !!h.transfer && !!coverage && isFileIdentity(coverage) && hasDigest(h.transfer);
  });
  return {
    key: requestKey(c, inspection),
    kind: "web",
    source: c.req.source,
    ts: c.req.timestamp,
    first: c,
    namesFile,
    graded: Boolean(inspection.attack) || inspection.spillFamilies.length > 0,
    inspection,
  };
}

function transferShape(c: TransferChain): Shape {
  return {
    key: transferKey(c),
    kind: "transfer",
    source: c.xfer.source,
    ts: c.xfer.timestamp,
    first: c,
    namesFile: isFileIdentity(c.coverage) && hasDigest(c.xfer),
    graded: false,
  };
}

/**
 * One request or transfer chain's shape key and the row it would map to, without an envelope: the
 * pre-grade probe of a record past the read bound (lateRecordRaise.ts, #3770), as `fold` grades it.
 */
export function webProbe(
  c: RequestChain | TransferChain,
  kind: "web" | "transfer",
): { key: string; probe: () => MappedEvent } {
  const shape = kind === "web" ? requestShape(c as RequestChain) : transferShape(c as TransferChain);
  return { key: shape.key, probe: () => mapRow(probeTally(shape), false) };
}

const probeTally = (shape: Shape): WebTally => {
  const { kind, source, first, inspection, ts, key, namesFile, graded } = shape;
  return { kind, source, first, inspection, count: 1, firstTs: ts, key, namesFile, graded };
};

// ───────────────────────────── rows ─────────────────────────────

function envelopeOf(t: WebTally): CanonicalEventEnvelope {
  const c = t.first;
  const ts = t.firstTs;
  if (t.overflow || !c) {
    return createCanonicalEvent({
      event: { category: "network", type: t.kind === "web" ? "http" : "transfer" },
      ...(t.kind === "web"
        ? {
            web: {
              method: "-",
              targetForm: "invalid",
              responseState: "not recorded",
              bodies: [],
              bodiesTotal: 0,
              records: t.count,
              folded: true,
            },
          }
        : {
            transfer: {
              coverage: "not-recorded",
              requests: [],
              requestsTotal: 0,
              requestState: "no request identity",
              records: t.count,
              folded: true,
            },
          }),
      time: { observed: ts, normalized: ts },
      evidence: { rawRecords: [{ source: t.source, locator: t.key }] },
      producer: { importer: "network", parserVersion: "1", mappingVersion: "web-chain-v1" },
    });
  }
  if ("req" in c) {
    const r = c.req;
    const view = targetView(r);
    const rawRecords = [
      { source: r.source, locator: r.locator, ...(r.uid ? { recordId: r.uid } : {}) },
      ...c.bodies.flatMap((h) =>
        h.transfer
          ? [
              {
                source: h.transfer.source,
                locator: h.transfer.locator,
                ...(h.transfer.fuid ? { recordId: h.transfer.fuid } : {}),
              },
            ]
          : [],
      ),
      ...(c.redirect?.next ? [{ source: c.redirect.next.source, locator: c.redirect.next.locator }] : []),
    ];
    const locatorMap: Record<string, string> = {};
    c.bodies.forEach((h, i) => {
      if (h.transfer) locatorMap[`web.bodies.${i}.transfer`] = h.transfer.locator;
    });
    if (c.redirect?.next) locatorMap["web.redirect.next"] = c.redirect.next.locator;
    return createCanonicalEvent({
      event: {
        category: "network",
        type: "http",
        action: r.method.toLowerCase(),
        ...(r.status !== undefined ? { outcome: String(r.status) } : {}),
      },
      ...(r.src ? { actor: { kind: "network", address: r.src } } : {}),
      ...(r.dst || view.host
        ? {
            target: {
              kind: "network",
              ...(r.dst ? { address: r.dst } : {}),
              ...(view.host ? { domain: view.host } : {}),
              ...(r.port ? { port: r.port } : {}),
            },
          }
        : {}),
      ...(r.src || r.dst
        ? {
            network: {
              ...(r.src ? { source: { address: r.src, provenance: "edge-observed" } } : {}),
              ...(r.dst ? { destination: { address: r.dst, ...(r.port ? { port: r.port } : {}) } } : {}),
              protocol: "http",
            },
          }
        : {}),
      web: webBlock(c, hopCoverage(c), t.count),
      time: { observed: ts, normalized: ts },
      evidence: { rawRecords: dedupRecords(rawRecords) },
      producer: { importer: "network", parserVersion: "1", mappingVersion: "web-chain-v1" },
      rawFieldMap: {
        "web.method": [r.source === "zeek-http" ? "method" : "http.http_method"],
        "time.observed": [r.source === "zeek-http" ? "ts" : "timestamp"],
      },
      locatorMap,
    });
  }
  const x = c.xfer;
  const rawRecords = [
    { source: x.source, locator: x.locator, ...(x.fuid ? { recordId: x.fuid } : {}) },
    ...c.requests.map((r) => ({
      source: r.source,
      locator: r.locator,
      ...(r.uid ? { recordId: r.uid } : {}),
    })),
  ];
  const locatorMap: Record<string, string> = {};
  c.requests.forEach((r, i) => {
    locatorMap[`transfer.requests.${i}`] = r.locator;
  });
  const identity = isFileIdentity(c.coverage);
  return createCanonicalEvent({
    event: { category: "network", type: "transfer", ...(x.over ? { action: x.over.toLowerCase() } : {}) },
    ...(x.tx?.length || x.rx?.length
      ? {
          ...(x.tx?.[0] ? { actor: { kind: "network", address: x.tx[0] } } : {}),
          ...(x.rx?.[0] ? { target: { kind: "network", address: x.rx[0] } } : {}),
        }
      : {}),
    ...(identity && (x.sha256 || x.md5)
      ? {
          file: {
            ...(x.sha256 ? { sha256: x.sha256 } : {}),
            ...(x.md5 ? { md5: x.md5 } : {}),
            ...(x.filename ? { name: x.filename } : {}),
          },
        }
      : x.filename
        ? { file: { name: x.filename } }
        : {}),
    transfer: transferBlock(c, t.count),
    time: { observed: ts, normalized: ts },
    evidence: { rawRecords: dedupRecords(rawRecords) },
    producer: { importer: "network", parserVersion: "1", mappingVersion: "web-chain-v1" },
    rawFieldMap: {
      "time.observed": [x.source === "zeek-files" ? "ts" : "timestamp"],
      ...(identity && x.sha256
        ? { "file.sha256": [x.source === "zeek-files" ? "sha256" : "fileinfo.sha256"] }
        : {}),
    },
    locatorMap,
  });
}

function dedupRecords<T extends { locator: string }>(records: T[]): T[] {
  const seen = new Set<string>();
  return records.filter((r) => (seen.has(r.locator) ? false : (seen.add(r.locator), true)));
}

function attackTags(attack: RequestInspection | null): string[] {
  if (!attack) return [];
  const clip = (t: string): string =>
    t.length > ATTACK_SLOT_MAX ? `${t.slice(0, ATTACK_SLOT_MAX - 1)}…` : t;
  return [
    `web-attack: ${showToken(attack.labels.join(","))}`,
    ...attack.shown.map((s) => {
      const fitted = fitShownSlots([s], ATTACK_SLOT_MAX, (t) => showToken(t).length);
      return `matched: ${clip(showToken(fitted))}`;
    }),
  ];
}

function describe(head: string, tags: string[], tail: string, mark: string): string {
  const room = DESCRIPTION_MAX - mark.length - head.length - tail.length;
  return `${head}${packTags(tags, Math.max(0, room))}${tail}${mark}`;
}

// A request row packs its bodies one by one into the room the fixed tags leave, and names the
// bodies it could not show with a count that is TRUE of the words — never "+1 more" over a list
// the length bound silently cut short.
function describeRequest(head: string, groups: RequestTagGroups, tail: string, mark: string): string {
  const fixed = DESCRIPTION_MAX - mark.length - head.length - tail.length;
  const beforeText = packTags(groups.before, fixed);
  const afterText = packTags(groups.after, Math.max(0, fixed - beforeText.length));
  const remainder = (n: number): string => (n > 0 ? ` [+${n} more bod${n === 1 ? "y" : "ies"}]` : "");
  let room = fixed - beforeText.length - afterText.length;
  const shown: string[] = [];
  for (const tag of groups.bodies) {
    const left = groups.bodiesTotal - shown.length - 1;
    if (tag.length + 3 + remainder(left).length > room) break;
    shown.push(tag);
    room -= tag.length + 3;
  }
  const bodiesText = shown.length ? ` [${shown.join("] [")}]` : "";
  return `${head}${beforeText}${bodiesText}${remainder(groups.bodiesTotal - shown.length)}${afterText}${tail}${mark}`;
}

// A late record's probe raise its row's words no longer earn: the row carries it, as an overflow row does.
const carried = (t: WebTally): Partial<MappedEvent> =>
  t.carry ? { ...t.carry, mitre: [...t.carry.mitre] } : {};

// `envelope: false` is a pre-grade probe (#3770): no aggregator annotator reads a web envelope.
function mapRow(t: WebTally, envelope = true): MappedEvent {
  const mark = identityMark(t.key);
  const n = t.count;
  const plural = n === 1 ? "" : "s";
  if (t.overflow || !t.first) {
    const what = t.kind === "web" ? "request" : "transfer";
    return {
      timestamp: t.firstTs,
      description: `[overflow: ${n} ${what} record${plural} beyond the retained bound folded; none shown]${mark}`,
      severity: "Info",
      mitre: [],
      // The raise of the raised shapes it holds (#3770): its words show none, so no rule re-finds it.
      ...(t.raise ? { ...t.raise, mitre: [...t.raise.mitre] } : {}),
      ...(envelope ? { canonical: envelopeOf(t) } : {}),
      aggKey: t.key,
      sources: [t.source.startsWith("zeek") ? "Zeek" : "Suricata"],
      origin: "wire",
    };
  }
  const c = t.first;
  if ("req" in c) {
    const { attack, spillFamilies, spillMitre } = t.inspection ?? inspect(c);
    const graded: Severity = attack || spillFamilies.length ? "Medium" : "Info";
    const mitre = [...new Set([...spillMitre, ...(attack ? ["T1190"] : [])])];
    const groups = requestTags(c, hopCoverage(c));
    const before = [
      ...attackTags(attack),
      ...(spillFamilies.length ? [`secret in request: ${spillFamilies.join(",")}`] : []),
      ...groups.before,
    ];
    return {
      timestamp: t.firstTs,
      description: describeRequest(requestHead(c), { ...groups, before }, ` — ${n} record${plural}`, mark),
      severity: graded,
      mitre,
      ...carried(t),
      ...(envelope ? { canonical: envelopeOf(t) } : {}),
      aggKey: t.key,
      sources: [c.req.source === "zeek-http" ? "Zeek" : "Suricata"],
      origin: "wire",
      ...(c.req.src ? { srcIp: c.req.src } : {}),
      ...(c.req.dst ? { dstIp: c.req.dst } : {}),
      ...(c.req.port ? { port: c.req.port } : {}),
    };
  }
  const x = c.xfer;
  const identity = isFileIdentity(c.coverage);
  return {
    timestamp: t.firstTs,
    description: describe(transferHead(c), transferTags(c), ` — ${n} record${plural}`, mark),
    severity: "Info",
    mitre: [],
    ...carried(t),
    ...(envelope ? { canonical: envelopeOf(t) } : {}),
    aggKey: t.key,
    sources: [x.source === "zeek-files" ? "Zeek" : "Suricata"],
    origin: "wire",
    ...(identity && x.sha256 ? { sha256: x.sha256 } : {}),
    ...(identity && x.md5 ? { md5: x.md5 } : {}),
    ...(x.flowSrc ? { srcIp: x.flowSrc } : {}),
    ...(x.flowDst ? { dstIp: x.flowDst } : {}),
  };
}

export interface WebRows {
  /** Rows a tagger rule raises (#3770): outside the family budget, bounded by WEB_SHAPES_MAX a kind. */
  raised: MappedEvent[];
  /** The rest: rows naming a file first, then graded rows, then the most seen, then the earliest — up to `budget`. */
  ranked: MappedEvent[];
}

export function mapWebRows(sinks: { requests: WebSink; transfers: WebSink }, budget: number): WebRows {
  const all = [...sinks.requests.rows.values(), ...sinks.transfers.rows.values()];
  return {
    raised: all.filter((t) => t.raise).map((t) => mapRow(t)),
    ranked: all
      .filter((t) => !t.raise)
      .sort(
        (a, b) =>
          Number(b.namesFile) - Number(a.namesFile) ||
          Number(b.graded) - Number(a.graded) ||
          b.count - a.count ||
          a.firstTs.localeCompare(b.firstTs),
      )
      .slice(0, budget)
      .map((t) => mapRow(t)),
  };
}

export type { CoverageKind };
