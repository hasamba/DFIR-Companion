import {
  SEVERITY_RANK,
  worstSeverity,
  type InvestigationState,
  type IOC,
  type ForensicEvent,
  type Severity,
} from "./stateTypes.js";
import { SubstringIndex } from "./substringIndex.js";
import { resolveHost, type HostAliasIndex } from "./hostAlias.js";
import { isMentionedIoc } from "./iocMentioned.js";
import { eventAccounts } from "./eventAccounts.js";

export { extractAccounts, learnableAccounts, FILE_EXT_USER } from "./accountExtract.js";

// Derives the asset ↔ IoC graph from the investigation state. An "asset" is a victim
// entity an event happened on: a HOST (from each event's `asset` field — populated by THOR,
// CSV/Velociraptor imports and the vision model) or an ACCOUNT (extracted from event text:
// DOMAIN\user or user@domain). An edge means "this IoC was seen in an event on this asset",
// so per asset you get all its IoCs and per IoC all the assets it touched. Pure + deterministic.
//
// v1: hosts and accounts. Services are a future asset type (no extractor yet).

export const ASSET_TYPES = ["host", "account", "service", "other"] as const;
export type AssetType = (typeof ASSET_TYPES)[number];

export function isAssetType(value: unknown): value is AssetType {
  return typeof value === "string" && (ASSET_TYPES as readonly string[]).includes(value);
}

export interface GraphAsset {
  id: string; // stable id, e.g. "host:alclient07"
  name: string; // display name
  type: AssetType;
  compromised: boolean; // has a finding, or a Critical/High event
  iocIds: string[]; // connected IoC ids
  findingIds: string[];
  eventCount: number;
  maxSeverity: Severity;
}

export interface GraphIoc {
  id: string;
  type: string;
  value: string;
  verdict?: string; // worst threat-intel verdict, if enriched
  assetIds: string[]; // connected asset ids
  // #1461: the value was read out of free text (a command line) — every edge from it is a
  // reference the asset was told about, never a connection it made. Absent = observed.
  mentioned?: true;
}

export interface AssetGraphEdge {
  asset: string;
  ioc: string;
  referenced?: true; // #1461: the IoC is `mentioned` — draw as a reference, not a connection
}

export interface AssetGraph {
  assets: GraphAsset[];
  iocs: GraphIoc[]; // only IoCs connected to ≥1 asset
  edges: AssetGraphEdge[];
}

// Optional time-window scope (#83): when set, only forensic events whose `timestamp` falls in
// [from, until] contribute to the graph, so brushing a range on the swimlane (or applying a saved
// dwell-window) narrows the asset/evidence graphs to that window. Both bounds are ISO-8601 UTC and
// independently optional (open-ended on either side). Shared by buildAssetGraph + buildEvidenceGraph.
export interface TimeWindow {
  from?: string;
  until?: string;
}

// True when an event is inside the window. Events with an unparseable/absent timestamp are KEPT —
// mirrors the dashboard's client-side _evMatchesTimeRange ("undated → can't prove out of range →
// keep") so the two filters agree. A null/empty window matches everything.
function eventInWindow(e: ForensicEvent, w?: TimeWindow): boolean {
  if (!w || (!w.from && !w.until)) return true;
  const t = Date.parse(e.timestamp);
  if (Number.isNaN(t)) return true;
  if (w.from) {
    const f = Date.parse(w.from);
    if (!Number.isNaN(f) && t < f) return false;
  }
  if (w.until) {
    const u = Date.parse(w.until);
    if (!Number.isNaN(u) && t > u) return false;
  }
  return true;
}

// The forensic timeline narrowed to a time window (returns the same array when no window is set, so
// the unfiltered path allocates nothing). Both graph builders funnel their timeline through this.
export function filterTimeline(events: readonly ForensicEvent[], w?: TimeWindow): ForensicEvent[] {
  if (!w || (!w.from && !w.until)) return events as ForensicEvent[];
  return events.filter((e) => eventInWindow(e, w));
}

// Dotted-quad shape (loose — any 4 dot-separated 1-3 digit groups). Used only to decide whether an
// IOC value needs boundary-aware description matching, not to validate octet ranges.
const IPV4_SHAPE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

// "Which IOC values appear in an event description". For IP-shaped values a raw substring match
// over-links — IOC `1.1.1.1` matches inside `11.1.1.10` and `192.168.1.1` inside `192.168.1.10` — so
// an IP occurrence only counts with no digit or dot on either side (mirrors the geographic-map fix,
// #133, and the boundary-aware token match in iocCorroboration.ts). All values are found in ONE pass
// per description: a per-value `includes`/regex was events × IoCs scans and pinned the server CPU on
// a real case. Built once per graph (not per event).
interface DescPattern {
  ioc: IOC;
  ipShaped: boolean;
}
interface DescIndex {
  index: SubstringIndex;
  patterns: DescPattern[];
}
function buildDescIndex(iocs: readonly IOC[]): DescIndex {
  const patterns: DescPattern[] = [];
  const values: string[] = [];
  for (const i of iocs) {
    // Match the IOC's own value plus any analyst-merged alias values (#82) — an event mentioning
    // the pre-merge duplicate value should still link to the canonical IOC.
    for (const v of [i.value, ...(i.aliasValues ?? [])].map((s) => s.toLowerCase())) {
      if (v.length < 4) continue;
      patterns.push({ ioc: i, ipShaped: IPV4_SHAPE.test(v) });
      values.push(v);
    }
  }
  return { index: new SubstringIndex(values), patterns };
}

/** Matches (plus one per text) one graph build may remember: about 8 MB of references. */
const MAX_REMEMBERED_MATCHES = 1_000_000;

const IP_NEIGHBOR = /[\d.]/;
// IoCs in pattern (= IoC list) order, not text order, so edges and asset IoC lists come out in the
// same order the old per-IoC loop produced.
function descriptionIocs(d: DescIndex, descLower: string): IOC[] {
  const hits = new Set<number>();
  d.index.forEachMatch(descLower, (p, start) => {
    if (hits.has(p)) return;
    if (d.patterns[p].ipShaped) {
      const end = start + d.index.patternLength(p);
      if (IP_NEIGHBOR.test(descLower.charAt(start - 1)) || IP_NEIGHBOR.test(descLower.charAt(end))) return;
    }
    hits.add(p);
  });
  return [...hits].sort((a, b) => a - b).map((p) => d.patterns[p].ioc);
}

function basename(p: string): string {
  return (p.split(/[\\/]/).pop() || p).toLowerCase();
}

const VERDICT_ORDER = ["malicious", "suspicious", "harmless", "unknown"];
function worstVerdict(i: IOC): string | undefined {
  let best: string | undefined;
  for (const e of i.enrichments ?? []) {
    if (best === undefined || VERDICT_ORDER.indexOf(e.verdict) < VERDICT_ORDER.indexOf(best))
      best = e.verdict;
  }
  return best;
}

export function buildAssetGraph(
  state: InvestigationState,
  window?: TimeWindow,
  aliasIndex?: HostAliasIndex,
): AssetGraph {
  const acc = createAssetGraphAccumulator(state, window, aliasIndex);
  for (const e of acc.timeline) acc.add(e);
  return acc.finish();
}

/**
 * buildAssetGraph in three parts (#3664): the timeline it reads, one event at a time, then the
 * result. buildAssetGraph runs it in one go; buildAssetGraphYielding (assetGraphYielding.ts) runs the
 * same steps with a turn for the event loop between slices, so both give the same graph.
 */
export interface AssetGraphAccumulator {
  /** The forensic timeline narrowed to the window: feed each of these to `add`, in order. */
  readonly timeline: readonly ForensicEvent[];
  add(e: ForensicEvent): void;
  finish(): AssetGraph;
}

export function createAssetGraphAccumulator(
  state: InvestigationState,
  window?: TimeWindow,
  aliasIndex?: HostAliasIndex,
): AssetGraphAccumulator {
  // Scope the timeline first (#83); IoCs/findings are still keyed off the full state, so only those
  // reached by an in-window event end up linked — out-of-window links simply don't form.
  const timeline = filterTimeline(state.forensicTimeline, window);
  const iocs = state.iocs;
  const byId = new Map(iocs.map((i) => [i.id, i] as const));
  const byValue = new Map<string, IOC>();
  for (const i of iocs) {
    byValue.set(i.value.toLowerCase(), i);
    // Analyst-merged duplicate values (#82, iocMerge.ts) still resolve onto this canonical IOC.
    for (const alias of i.aliasValues ?? []) byValue.set(alias.toLowerCase(), i);
  }
  const findingById = new Map(state.findings.map((f) => [f.id, f] as const));
  const descIndex = buildDescIndex(iocs);

  const assetMap = new Map<string, GraphAsset>();
  const linkedIocs = new Map<string, Set<string>>(); // asset id → the IoC ids already linked to it
  const edges: AssetGraphEdge[] = [];
  // Asset id → its finding ids, for an O(1) dedupe beside the ordered `findingIds` array (#2058).
  const assetFindings = new Map<string, Set<string>>();

  function ensureAsset(type: AssetType, name: string): GraphAsset {
    const id = `${type}:${name.toLowerCase()}`;
    let a = assetMap.get(id);
    if (!a) {
      a = {
        id,
        name,
        type,
        compromised: false,
        iocIds: [],
        findingIds: [],
        eventCount: 0,
        maxSeverity: "Info",
      };
      assetMap.set(id, a);
    }
    return a;
  }
  function link(a: GraphAsset, ioc: IOC): void {
    let linked = linkedIocs.get(a.id);
    if (!linked) linkedIocs.set(a.id, (linked = new Set()));
    if (linked.has(ioc.id)) return;
    linked.add(ioc.id);
    edges.push({ asset: a.id, ioc: ioc.id, ...(isMentionedIoc(ioc) ? { referenced: true } : {}) });
    a.iocIds.push(ioc.id);
  }

  function addFindingIds(a: GraphAsset, fids: readonly string[]): void {
    let seen = assetFindings.get(a.id);
    if (!seen) assetFindings.set(a.id, (seen = new Set()));
    for (const fid of fids) {
      if (seen.has(fid)) continue;
      seen.add(fid);
      a.findingIds.push(fid);
    }
  }

  // Telemetry repeats its descriptions (a large case had 73k events and 16k texts), so each text is
  // searched once per graph. Keyed on the exact text; dies with the accumulator. Past
  // MAX_REMEMBERED_MATCHES no further text is kept, so many unique, match-heavy texts stay bounded.
  const iocsByDescription = new Map<string, readonly IOC[]>();
  let remembered = 0;
  function iocsInDescription(description: string): readonly IOC[] {
    let hits = iocsByDescription.get(description);
    if (!hits) {
      hits = descriptionIocs(descIndex, description.toLowerCase());
      remembered += hits.length + 1;
      if (remembered <= MAX_REMEMBERED_MATCHES) iocsByDescription.set(description, hits);
    }
    return hits;
  }

  // Which IoCs an event references: structured fields, IoCs from its findings, and IoC
  // values that appear in the event description.
  function referencedIocs(e: ForensicEvent): IOC[] {
    const found = new Map<string, IOC>();
    const add = (i?: IOC) => {
      if (i) found.set(i.id, i);
    };
    if (e.sha256) add(byValue.get(e.sha256.toLowerCase()));
    if (e.md5) add(byValue.get(e.md5.toLowerCase()));
    if (e.path) {
      add(byValue.get(e.path.toLowerCase()));
      add(byValue.get(basename(e.path)));
    }
    if (e.processName) add(byValue.get(e.processName.toLowerCase()));
    for (const fid of e.relatedFindingIds) {
      const f = findingById.get(fid);
      if (f) for (const iid of f.relatedIocs) add(byId.get(iid));
    }
    for (const i of iocsInDescription(e.description)) add(i);
    return [...found.values()];
  }

  function add(e: ForensicEvent): void {
    const assetsForEvent: GraphAsset[] = [];
    if (e.asset && e.asset.trim()) {
      // Merge alias spellings (short name vs FQDN, or an explicit analyst merge) onto one asset
      // node — otherwise "WIN11" and "WIN11.windomain.local" show up as two separate hosts.
      const hostName = aliasIndex ? resolveHost(aliasIndex, e.asset.trim()) : e.asset.trim();
      assetsForEvent.push(ensureAsset("host", hostName));
    }
    for (const acct of eventAccounts(e)) assetsForEvent.push(ensureAsset("account", acct));
    if (assetsForEvent.length === 0) return;

    const refIocs = referencedIocs(e);
    for (const a of assetsForEvent) {
      a.eventCount++;
      a.maxSeverity = worstSeverity(a.maxSeverity, e.severity);
      addFindingIds(a, e.relatedFindingIds);
      for (const ioc of refIocs) link(a, ioc);
    }
  }

  return { timeline, add, finish };

  function finish(): AssetGraph {
    for (const a of assetMap.values()) {
      a.compromised = a.findingIds.length > 0 || a.maxSeverity === "Critical" || a.maxSeverity === "High";
    }

    const iocAssetIds = new Map<string, string[]>();
    for (const edge of edges) {
      const arr = iocAssetIds.get(edge.ioc) ?? [];
      arr.push(edge.asset);
      iocAssetIds.set(edge.ioc, arr);
    }
    const graphIocs: GraphIoc[] = [];
    for (const [iid, assetIds] of iocAssetIds) {
      const i = byId.get(iid);
      if (!i) continue;
      graphIocs.push({
        id: i.id,
        type: i.type,
        value: i.value,
        verdict: worstVerdict(i),
        assetIds,
        ...(isMentionedIoc(i) ? { mentioned: true } : {}),
      });
    }

    const assets = [...assetMap.values()].sort(
      (a, b) =>
        Number(b.compromised) - Number(a.compromised) ||
        SEVERITY_RANK[a.maxSeverity] - SEVERITY_RANK[b.maxSeverity] ||
        a.name.localeCompare(b.name),
    );
    graphIocs.sort((a, b) => a.value.localeCompare(b.value));

    return { assets, iocs: graphIocs, edges };
  }
}
