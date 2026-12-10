// IOC provenance CHAIN (#247) — for one IOC, the full story: which event(s) it was seen in, which
// enrichment lookups ran against it, and which findings cite it. Distinct from iocProvenance.ts
// (which only classes detection-linked vs telemetry-only) and iocCorroboration.ts (which only lists
// distinct TOOL names) — this assembles the actual timestamped steps. Pure, derived on read, like
// those siblings — never mutates state.
//
// IMPORTANT CAVEAT: not every importer records which specific event produced an IOC (addIoc() takes
// only a type+value in most of the ~20 importers), so the "extraction" leg falls back to APPROXIMATE
// — the same indexed exact-token match iocCorroboration/iocProvenance already use — whenever an IOC
// has no (or no resolvable) IOC.extractedFrom link. 5 priority importers (SIEM/EVTX, Security Onion,
// Network, Combined-log, Velociraptor) DO populate extractedFrom, so buildIocProvenanceChains prefers
// that authoritative link when present. Check `extractionAuthoritative` on the returned chain to see
// which path applied for a given IOC. Enrichment lookups ARE authoritative (IOC.enrichments already
// carries a real fetchedAt per hit). Findings ARE
// authoritative (Finding.relatedIocs is a real reference). There is no data model for "which playbook
// task referenced this IOC" (playbook tasks don't carry IOC ids) — that leg is intentionally omitted
// rather than faked as an always-empty field; playbook linkage would need new state, tracked in #247.

import type { Finding, ForensicEvent, IOC, IocEnrichmentTemporal } from "./stateTypes.js";

const TOKEN_RE = /[\w.@:/\\-]{3,}/g;
/** The extraction rows a chain shows; the rest are counted in `extractionTruncated`. */
export const MAX_EXTRACTION_EVENTS = 25;

export interface ProvenanceExtractionEvent {
  eventId: string;
  timestamp: string;
  description: string;
  severity: ForensicEvent["severity"];
  sources?: string[];
  artifactName?: string; // the specific artifact/source-tool identifier (e.g. "Windows.Network.DNS"),
  // finer-grained than `sources` (e.g. "Velociraptor") — set by importers that know it
  count?: number; // records this event stands for when aggregation collapsed repeats; absent ⇒ 1
  endTimestamp?: string; // last occurrence of a collapsed group (`timestamp` is the first)
  valueHidden?: true; // the IOC value appears NOWHERE in this event's stored text or fields — see below
}

export interface ProvenanceEnrichmentLookup {
  source: string;
  verdict: string;
  score?: string;
  fetchedAt: string;
  link?: string;
  // The provider's own dated facts (#933 item 19) — a scan date, a submission date, a report
  // window — so the chain shows WHEN the assertion was measured beside when the lookup ran.
  temporal?: IocEnrichmentTemporal;
}

export interface ProvenanceFindingRef {
  findingId: string;
  title: string;
  severity: Finding["severity"];
  status: Finding["status"];
  firstSeen: string;
}

export interface IocProvenanceChain {
  iocId: string;
  value: string;
  type: IOC["type"];
  extraction: ProvenanceExtractionEvent[];
  extractionTruncated: number; // count of matching events dropped past MAX_EXTRACTION_EVENTS, 0 if none
  // The earliest and latest DATED extraction times across EVERY matching event, computed before
  // the display cap — so a value seen 300 times still reports its last sighting (#933 item 19).
  extractionEarliest?: string;
  extractionLatest?: string;
  extractionAuthoritative: boolean; // true when extraction came from IOC.extractedFrom (a real link),
  // false when it's the value-match guess below
  enrichment: ProvenanceEnrichmentLookup[];
  findings: ProvenanceFindingRef[];
}

// Does this event's STORED record actually contain the IOC value? A link can be real and still land
// on an event whose text never names the value, for two reasons (#640): aggregation keeps only the
// FIRST collapsed row's text, and `description`/`message` are truncated before storage. Reporting
// the link without reporting that gap reads as a mis-attribution to the analyst. Searches the same
// fields the approximate matcher indexes, plus `message` and the process/command fields an IOC can
// legitimately come from — anything the dashboard can put in front of the analyst.
function eventShowsValue(e: ForensicEvent, needle: string): boolean {
  const fields = [
    e.description,
    e.message,
    e.sha256,
    e.md5,
    e.srcIp,
    e.dstIp,
    e.path,
    e.processName,
    e.parentName,
    e.commandLine,
    e.asset,
  ];
  for (const f of fields) if (f && f.toLowerCase().includes(needle)) return true;
  return false;
}

// Build the chain for every IOC in one pass: index events + findings ONCE (O(events + findings)),
// then look each IOC up (O(iocs)) — same shape as deriveIocSources, so it scales to a real case's
// IOC count without re-scanning the timeline per IOC.
//
// Incremental (#1444): the builder knows the IOC values and the authoritative `extractedFrom` ids
// up front and retains ONLY the events that hit one of them, so a 900k-row super-timeline fed
// batch by batch costs the matches, never the case. `buildIocProvenanceChains` is this builder
// fed once.
export interface IocProvenanceChainBuilder {
  add(events: readonly ForensicEvent[]): void;
  finish(): Record<string, IocProvenanceChain>;
  /** Distinct events held so far — the memory bound, for tests. */
  retainedEvents(): number;
}

export function createIocProvenanceChainBuilder(
  iocs: readonly IOC[],
  findings: readonly Finding[],
): IocProvenanceChainBuilder {
  const wantedKeys = new Set<string>();
  const wantedIds = new Set<string>();
  for (const ioc of iocs) {
    const key = ioc.value.trim().toLowerCase();
    if (key.length >= 3) wantedKeys.add(key);
    for (const id of ioc.extractedFrom ?? []) wantedIds.add(id);
  }

  const eventIndex = new Map<string, ForensicEvent[]>();
  // The STRUCTURED-field matches on their own: a hash or a path an importer set as a field, not a
  // token that happens to appear in a description. An authoritative extraction link is unioned
  // with these (never with description tokens), so a transfer row that names the hash IOC as its
  // own (#993) cannot hide the endpoint event that carries the same hash as a field.
  const structuredIndex = new Map<string, ForensicEvent[]>();
  const eventById = new Map<string, ForensicEvent>();
  const retained = new Set<string>();
  const addTo = (index: Map<string, ForensicEvent[]>, raw: string | undefined, e: ForensicEvent): void => {
    if (!raw) return;
    const key = raw.trim().toLowerCase();
    if (key.length < 3 || !wantedKeys.has(key)) return;
    let list = index.get(key);
    if (!list) {
      list = [];
      index.set(key, list);
    }
    list.push(e);
    retained.add(e.id);
  };
  const addEvent = (raw: string | undefined, e: ForensicEvent): void => addTo(eventIndex, raw, e);

  const add = (events: readonly ForensicEvent[]): void => {
    if (iocs.length === 0) return;
    for (const e of events) {
      for (const structured of [e.sha256, e.md5, e.srcIp, e.dstIp, e.path]) {
        addEvent(structured, e);
        addTo(structuredIndex, structured, e);
      }
      if (wantedKeys.size) {
        const tokens = (e.description || "").match(TOKEN_RE);
        if (tokens) for (const t of tokens) addEvent(t, e);
      }
      if (wantedIds.has(e.id)) {
        eventById.set(e.id, e);
        retained.add(e.id);
      }
    }
  };

  return {
    add,
    finish: () => finishChains(iocs, findings, eventIndex, structuredIndex, eventById),
    retainedEvents: () => retained.size,
  };
}

export function buildIocProvenanceChains(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
  findings: readonly Finding[],
): Record<string, IocProvenanceChain> {
  const builder = createIocProvenanceChainBuilder(iocs, findings);
  builder.add(events);
  return builder.finish();
}

function finishChains(
  iocs: readonly IOC[],
  findings: readonly Finding[],
  eventIndex: ReadonlyMap<string, ForensicEvent[]>,
  structuredIndex: ReadonlyMap<string, ForensicEvent[]>,
  eventById: ReadonlyMap<string, ForensicEvent>,
): Record<string, IocProvenanceChain> {
  const out: Record<string, IocProvenanceChain> = {};
  if (iocs.length === 0) return out;

  const findingIndex = new Map<string, Finding[]>();
  for (const f of findings) {
    for (const iocId of f.relatedIocs || []) {
      let list = findingIndex.get(iocId);
      if (!list) {
        list = [];
        findingIndex.set(iocId, list);
      }
      list.push(f);
    }
  }

  for (const ioc of iocs) {
    const authoritativeIds = (ioc.extractedFrom ?? []).filter((id) => eventById.has(id));
    const extractionAuthoritative = authoritativeIds.length > 0;
    let dedup: ForensicEvent[];
    if (extractionAuthoritative) {
      const seen = new Set<string>();
      dedup = [];
      for (const id of authoritativeIds) {
        if (!seen.has(id)) {
          seen.add(id);
          dedup.push(eventById.get(id)!);
        }
      }
      const key = ioc.value.trim().toLowerCase();
      for (const e of key.length >= 3 ? (structuredIndex.get(key) ?? []) : []) {
        if (!seen.has(e.id)) {
          seen.add(e.id);
          dedup.push(e);
        }
      }
    } else {
      const key = ioc.value.trim().toLowerCase();
      const matched = key.length >= 3 ? (eventIndex.get(key) ?? []) : [];
      const seenIds = new Set<string>();
      dedup = [];
      for (const e of matched) {
        if (!seenIds.has(e.id)) {
          seenIds.add(e.id);
          dedup.push(e);
        }
      }
    }
    dedup.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    const datedTimes = dedup
      .flatMap((e) => [e.timestamp, e.endTimestamp ?? ""])
      .filter((t) => t && Number.isFinite(Date.parse(t)))
      .sort();
    out[ioc.id] = assembleIocChain(ioc, findingIndex.get(ioc.id) ?? [], {
      shown: dedup.slice(0, MAX_EXTRACTION_EVENTS),
      total: dedup.length,
      earliest: datedTimes[0],
      latest: datedTimes.at(-1),
      authoritative: extractionAuthoritative,
    });
  }
  return out;
}

/** One IOC's matched extraction events, already reduced to what the chain shows (#3528). */
export interface IocChainExtractionSlice {
  /** The earliest matches in chain order (sorted by timestamp), at most MAX_EXTRACTION_EVENTS. */
  shown: readonly ForensicEvent[];
  /** Every matching event, shown or not. */
  total: number;
  /** The earliest and latest dated timestamp/endTimestamp across EVERY match. */
  earliest?: string;
  latest?: string;
  authoritative: boolean;
}

/**
 * The chain for one IOC from its extraction slice and the findings that cite it. Shared by the
 * all-IOC builder and the one-IOC read, whose worker picks the slice itself (#3528).
 */
export function assembleIocChain(
  ioc: IOC,
  citingFindings: readonly Finding[],
  slice: IocChainExtractionSlice,
): IocProvenanceChain {
  const needle = ioc.value.trim().toLowerCase();
  const extraction: ProvenanceExtractionEvent[] = slice.shown.slice(0, MAX_EXTRACTION_EVENTS).map((e) => ({
    eventId: e.id,
    timestamp: e.timestamp,
    description: e.description,
    severity: e.severity,
    sources: e.sources && e.sources.length ? e.sources : undefined,
    artifactName: e.artifactName,
    ...(e.count && e.count > 1 ? { count: e.count } : {}),
    ...(e.count && e.count > 1 && e.endTimestamp ? { endTimestamp: e.endTimestamp } : {}),
    ...(needle && !eventShowsValue(e, needle) ? { valueHidden: true as const } : {}),
  }));

  const enrichment: ProvenanceEnrichmentLookup[] = (ioc.enrichments ?? [])
    .slice()
    .sort((a, b) => a.fetchedAt.localeCompare(b.fetchedAt))
    .map((en) => ({
      source: en.source,
      verdict: en.verdict,
      score: en.score,
      fetchedAt: en.fetchedAt,
      link: en.link,
      ...(en.temporal ? { temporal: en.temporal } : {}),
    }));

  const citing: ProvenanceFindingRef[] = citingFindings
    .slice()
    .sort((a, b) => a.firstSeen.localeCompare(b.firstSeen))
    .map((f) => ({
      findingId: f.id,
      title: f.title,
      severity: f.severity,
      status: f.status,
      firstSeen: f.firstSeen,
    }));

  return {
    iocId: ioc.id,
    value: ioc.value,
    type: ioc.type,
    extraction,
    extractionTruncated: Math.max(0, slice.total - MAX_EXTRACTION_EVENTS),
    ...(slice.earliest ? { extractionEarliest: slice.earliest } : {}),
    ...(slice.latest ? { extractionLatest: slice.latest } : {}),
    extractionAuthoritative: slice.authoritative,
    enrichment,
    findings: citing,
  };
}
