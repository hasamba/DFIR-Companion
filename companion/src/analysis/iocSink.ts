// The import-scoped IOC sink shared by every deterministic importer (moved out of siemImport.ts
// under the file-size ledger, #1266): dedup by type+value, the per-row -> per-file merge that keeps
// every producing row's aggKey, and the final aggKey -> case-event-id resolution into extractedFrom.
import { isNonIndicatorVendorIp } from "./ipHygiene.js";
import { SEVERITY_RANK, type IocProvenance, type Severity } from "./stateTypes.js";

export interface SiemIoc {
  type: "ip" | "domain" | "hash" | "file" | "process" | "url" | "sid" | "other";
  value: string;
  // Import-scoped only: the aggKey(s) of the row(s) that produced this IOC within one parse call.
  // Resolved to real case-scoped event ids by pipeline.ts and converted into `extractedFrom`;
  // never itself persisted into case state. Read-only: mergeRowIocs indexes the long lists (#4032).
  sourceAggKeys?: readonly string[];
  // Case-scoped event id(s) this IOC was authoritatively extracted from. Set by pipeline.ts after
  // resolving sourceAggKeys; empty/absent falls back to iocProvenanceChain.ts's approximate matcher.
  extractedFrom?: string[];
  provenance?: IocProvenance; // #1266 — see stateTypes.ts; plain (absent) wins over marked at every sink
  // Short context the importer recorded with the value (#2543), e.g. "AWS access key — issued by
  // CreateAccessKey for dev at …". First sighting wins, here and in stateMerge.ts.
  note?: string;
}

// An address inside a vendor's own single-tenant service space is a fact about the vendor, not an
// indicator (#1530). Twelve Microsoft and Akamai service addresses sat in one case's IOC list as
// type `ip`, indistinguishable from the six real C2 addresses, and the attack graph offered all
// eighteen as candidate C2. They are kept — with their event links, their dedup and their note (the
// merge writes `vendor: …` beside the value) — as type `other`, which is the type that means
// "recorded, not accused". It also keeps threat-intel quota off Microsoft's CDN. Multi-tenant edge
// space (Cloudflare) is deliberately NOT retyped: anyone can front C2 behind it, so the analyst is
// told whose edge it is and the address stays a full indicator.
function effectiveType(type: SiemIoc["type"], value: string): SiemIoc["type"] {
  return type === "ip" && isNonIndicatorVendorIp(value) ? "other" : type;
}

export function addIoc(
  sink: Map<string, SiemIoc>,
  rawType: SiemIoc["type"],
  value: string,
  provenance?: IocProvenance,
  note?: string,
): void {
  const v = value.trim();
  if (!v) return;
  // The key must be computed from the type actually stored, or the map key and the record disagree.
  const type = effectiveType(rawType, v);
  const key = `${type}:${v.toLowerCase()}`;
  const existing = sink.get(key);
  if (!existing)
    sink.set(key, { type, value: v, ...(provenance ? { provenance } : {}), ...(note ? { note } : {}) });
  // #1266: plain wins, order-independently — a later ordinary sighting un-marks, a later marked one
  // cannot mark. The same rule is applied again at mergeRowIocs and stateMerge.
  else if (existing.provenance && !provenance) {
    const { provenance: _dropped, ...plain } = existing;
    sink.set(key, plain);
  }
}

// One value can sit in every row of a file, and searching then copying its whole link list per row
// made the import quadratic (#4032). A list longer than INDEX_FROM gets a set of its keys and grows in
// place; a shorter one is cheap to copy and needs no set. The index is per sink, and it covers only
// lists made here, so a list a caller supplied or another sink holds is copied, never written to.
const INDEX_FROM = 64;
interface KeyIndex {
  keys: string[];
  seen: Set<string>;
}
const keyIndexes = new WeakMap<Map<string, SiemIoc>, WeakMap<readonly string[], KeyIndex>>();

function withKey(
  fileSink: Map<string, SiemIoc>,
  keys: readonly string[],
  aggKey: string | undefined,
): readonly string[] {
  if (!aggKey) return keys;
  if (keys.length < INDEX_FROM) return keys.includes(aggKey) ? keys : [...keys, aggKey];
  const indexes = keyIndexes.get(fileSink) ?? new WeakMap<readonly string[], KeyIndex>();
  keyIndexes.set(fileSink, indexes);
  const index = indexes.get(keys) ?? { keys: [...keys], seen: new Set(keys) };
  indexes.set(index.keys, index);
  if (!index.seen.has(aggKey)) {
    index.seen.add(aggKey);
    index.keys.push(aggKey);
  }
  return index.keys;
}

// An entry new to a sink must not share its link list with the sink it came from.
function ownLinks(ioc: SiemIoc): SiemIoc {
  return ioc.sourceAggKeys ? { ...ioc, sourceAggKeys: [...ioc.sourceAggKeys] } : ioc;
}

// Merge a per-row IOC sink into the file-level sink once that row's aggKey (from its MappedEvent)
// is known, unioning sourceAggKeys so a value seen across multiple rows keeps every row's link.
// Call with no aggKey for a row that produced IOCs but no event (e.g. non-alert network telemetry)
// — the value still merges in, just without a link, matching today's approximate-only behavior.
export function mergeRowIocs(
  fileSink: Map<string, SiemIoc>,
  rowSink: Map<string, SiemIoc>,
  aggKey?: string,
): void {
  for (const [key, ioc] of rowSink) {
    const existing = fileSink.get(key);
    const nextKeys = withKey(fileSink, existing?.sourceAggKeys ?? [], aggKey);
    // #1266: plain wins here too — `...(existing ?? ioc)` alone would make the marker first-wins.
    const { provenance: _dropped, ...base } = existing ?? ownLinks(ioc);
    const provenance = existing
      ? existing.provenance && ioc.provenance
        ? existing.provenance
        : undefined
      : ioc.provenance;
    const note = existing ? (existing.note ?? ioc.note) : ioc.note;
    fileSink.set(key, {
      ...base,
      ...(note ? { note } : {}),
      ...(provenance ? { provenance } : {}),
      ...(nextKeys.length ? { sourceAggKeys: nextKeys } : {}),
    });
  }
}

// Resolve each IOC's sourceAggKeys against a final aggKey->event-id lookup (built once events have
// their case-scoped ids), stamping extractedFrom. An aggKey with no match (e.g. the event was
// capped by maxEvents) is silently dropped — that IOC just falls back to approximate matching.
export function resolveExtractedFrom(
  iocs: readonly SiemIoc[],
  eventIdByAggKey: ReadonlyMap<string, string>,
): SiemIoc[] {
  return iocs.map((c) => {
    if (!c.sourceAggKeys?.length) return c;
    const ids = [
      ...new Set(c.sourceAggKeys.map((k) => eventIdByAggKey.get(k)).filter((x): x is string => !!x)),
    ];
    return ids.length ? { ...c, extractedFrom: ids } : c;
  });
}

// ── Severity-ranked cap (#3432) ─────────────────────────────────────────────────────────────────
// An import keeps at most maxIocs IOCs. Kept in first-seen order alone, a big Velociraptor collection
// filled the cap with Info rows read early (file listings, process lists) and a Critical THOR alert
// later in the file lost its file path and hashes. `rank` holds, per IOC key, the best severity of a
// row that produced it (SEVERITY_RANK: Critical 0 … Info 4); a key with no rank counts as Info.
const UNRANKED = SEVERITY_RANK.Info;

export function noteIocRank(rank: Map<string, number>, keys: Iterable<string>, severity: Severity): void {
  const r = SEVERITY_RANK[severity];
  for (const k of keys) if (r < (rank.get(k) ?? UNRANKED + 1)) rank.set(k, r);
}

// The keys that survive a cap of `max`: best rank first, position in the sink inside a rank.
function survivors(sink: Map<string, SiemIoc>, rank: Map<string, number>, max: number): Set<string> {
  const buckets: string[][] = Array.from({ length: UNRANKED + 1 }, () => []);
  for (const key of sink.keys()) buckets[rank.get(key) ?? UNRANKED].push(key);
  return new Set(buckets.flat().slice(0, Math.max(0, max)));
}

/** The capped IOC list. Under the cap it is the sink as is; on overflow the most severe survive,
 * returned in the sink's own order so ids change as little as possible. */
export function rankedIocs(sink: Map<string, SiemIoc>, rank: Map<string, number>, max: number): SiemIoc[] {
  if (sink.size <= max) return [...sink.values()];
  const keep = survivors(sink, rank, max);
  return [...sink].filter(([k]) => keep.has(k)).map(([, v]) => v);
}

/** The same cap applied in place, for a sink that lives across batches: losers leave both maps. */
export function trimRankedIocSink(sink: Map<string, SiemIoc>, rank: Map<string, number>, max: number): void {
  if (sink.size <= max) return;
  const keep = survivors(sink, rank, max);
  for (const key of [...sink.keys()]) {
    if (keep.has(key)) continue;
    sink.delete(key);
    rank.delete(key);
  }
}
