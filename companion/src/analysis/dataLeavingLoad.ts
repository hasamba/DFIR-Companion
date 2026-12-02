// The store recipe for "Data leaving the network" (#3235): the one module that reads the raw record
// for it. Shared by the panel route and the report writer, so both show the same numbers.
//
// THE BOUNDARY. Most byte telemetry (Zeek conn, flow logs, SRUM rows) is graded Info and lives in the
// super-timeline only, so a panel reading the forensic timeline alone would call nearly every host
// "unknown". This reads the raw record the way the Host Scope ledger does (hostScopeLoad.ts): one
// memoized scan that keeps a small projection — byte counters, the event's id, time, hosts, a clipped
// description — and host names. It is analyst-facing and deterministic: it imports nothing AI-related,
// writes nothing, promotes nothing, and no model reads what it returns. forensicBoundary.test.ts pins
// all of that; ARCHITECTURE.md lists it beside the other analyst-facing reads.

import type { ForensicEvent } from "./stateTypes.js";
import type { ByteRow, DataLeavingSummary, LegacyByteRow } from "./dataLeavingTypes.js";
import { buildDataLeaving } from "./dataLeaving.js";
import { isByteRow, projectByteRow } from "./dataLeavingRows.js";
import { buildHostBindingIndex, resolveIpAtTime } from "./hostBinding.js";
import { loadHostAliasIndex, type CaseStateReader, type HostScopeSources } from "./hostScopeLoad.js";
import { abortError } from "./abortable.js";
import { trackedWork } from "./pendingWork.js";
import { inScope, NO_SCOPE, type ScopeWindow } from "./scope.js";
import { falsePositiveEventIds, type FalsePositiveMarker } from "./falsePositive.js";

const DATA_LEAVING_SCAN = "data-leaving-bytes";
/** Byte rows one scan keeps; past it the scan stops collecting and the summary says so. */
export const MAX_SCANNED_BYTE_ROWS = 150_000;
/** Projections kept in the shared scan cache; a larger result is used once and not held. */
const MAX_CACHED_BYTE_ROWS = 50_000;
/** How close in time an IP → host binding must be to the record it names (as lateralDirection.ts). */
const BINDING_TOLERANCE_MS = 60 * 60_000;

export interface RawByteScan {
  rows: ByteRow[];
  legacy: LegacyByteRow[];
  hosts: string[];
  capped: boolean;
}

/** What the loader reads from the super-timeline store — nothing else. */
export interface DataLeavingRawSource {
  eventBatches(caseId: string): AsyncIterable<ForensicEvent[]>;
  memoizeScan?<T>(
    caseId: string,
    name: string,
    reduce: (batches: AsyncIterable<ForensicEvent[]>) => Promise<T>,
    opts?: { cacheable?: (value: T) => boolean },
  ): Promise<T>;
  meta?(caseId: string): Promise<{ evictedTotal: number }>;
}

export interface DataLeavingSources extends Pick<HostScopeSources, "assetOverrides" | "fleet"> {
  state: CaseStateReader;
  superTimeline?: DataLeavingRawSource;
}

export interface DataLeavingOptions {
  signal?: AbortSignal;
  /** The report's own projection: the filtered forensic timeline, and a filter for raw rows. */
  forensic?: readonly ForensicEvent[];
  keepRaw?: (row: { id: string; timestamp: string }) => boolean;
}

export async function scanRawBytes(batches: AsyncIterable<ForensicEvent[]>): Promise<RawByteScan> {
  const scan: RawByteScan = { rows: [], legacy: [], hosts: [], capped: false };
  const hosts = new Set<string>();
  for await (const batch of batches) {
    for (const e of batch) {
      if (e.asset) hosts.add(e.asset);
      const p = projectByteRow(e, false);
      if (!p) continue;
      if (!isByteRow(p)) scan.legacy.push(p);
      else if (scan.rows.length < MAX_SCANNED_BYTE_ROWS) scan.rows.push(p);
      else scan.capped = true;
    }
  }
  scan.hosts = [...hosts];
  return scan;
}

async function rawScan(source: DataLeavingRawSource | undefined, caseId: string): Promise<RawByteScan> {
  if (!source) return { rows: [], legacy: [], hosts: [], capped: false };
  if (!source.memoizeScan) return scanRawBytes(source.eventBatches(caseId));
  return source.memoizeScan(caseId, DATA_LEAVING_SCAN, scanRawBytes, {
    cacheable: (v) => v.rows.length + v.legacy.length <= MAX_CACHED_BYTE_ROWS,
  });
}

function forensicSplit(events: readonly ForensicEvent[]): { rows: ByteRow[]; legacy: LegacyByteRow[] } {
  const rows: ByteRow[] = [];
  const legacy: LegacyByteRow[] = [];
  for (const e of events) {
    const p = projectByteRow(e, true);
    if (p && isByteRow(p)) rows.push(p);
    else if (p) legacy.push(p);
  }
  return { rows, legacy };
}

/** A host name for an internal address, only when the case's logon evidence names exactly one. */
function hostResolver(
  forensic: readonly ForensicEvent[],
  aliasIndex: Awaited<ReturnType<typeof loadHostAliasIndex>>,
): (ip: string, at: string) => string | undefined {
  const index = buildHostBindingIndex(forensic, aliasIndex);
  return (ip, at) => {
    const hosts = new Set(resolveIpAtTime(index, ip, at, BINDING_TOLERANCE_MS).map((b) => b.host));
    return hosts.size === 1 ? [...hosts][0] : undefined;
  };
}

export async function loadDataLeaving(
  sources: DataLeavingSources,
  caseId: string,
  opts: DataLeavingOptions = {},
): Promise<DataLeavingSummary> {
  return trackedWork(async () => {
    const forensic =
      opts.forensic ?? (await sources.state.load(caseId, { signal: opts.signal })).forensicTimeline;
    const aliasIndex = await loadHostAliasIndex(sources, caseId);
    // Checked before the shared, memoized scan, which never takes the signal (#2128).
    if (opts.signal?.aborted) throw abortError();
    const raw = await rawScan(sources.superTimeline, caseId);
    const keep = opts.keepRaw ?? (() => true);
    const own = forensicSplit(forensic);
    const forensicIds = new Set(forensic.map((e) => e.id));
    // A raw copy of a forensic row is the same record; the forensic copy keeps the "jump" target.
    const rawRows = raw.rows.filter((r) => !forensicIds.has(r.id) && keep(r));
    const rawLegacy = raw.legacy.filter((r) => !forensicIds.has(r.id) && keep(r));
    // A report names only hosts its own rows name: a host seen only in excluded raw rows stays out.
    const rawHosts = opts.keepRaw
      ? [...rawRows, ...rawLegacy].flatMap((r) => (r.asset ? [r.asset] : []))
      : raw.hosts;
    const evicted = sources.superTimeline?.meta ? (await sources.superTimeline.meta(caseId)).evictedTotal : 0;
    const summary = buildDataLeaving({
      rows: [...own.rows, ...rawRows],
      legacy: [...own.legacy, ...rawLegacy],
      hosts: [...forensic.flatMap((e) => (e.asset ? [e.asset] : [])), ...rawHosts],
      forensic,
      resolveHost: hostResolver(forensic, aliasIndex),
      evictedRows: evicted,
    });
    return raw.capped
      ? {
          ...summary,
          notes: [
            ...summary.notes,
            `Only the first ${MAX_SCANNED_BYTE_ROWS} byte rows of the raw record were read.`,
          ],
        }
      : summary;
  });
}

export interface ReportFilterSources {
  scope?: { load(caseId: string): Promise<ScopeWindow> };
  falsePositives?: { load(caseId: string): Promise<FalsePositiveMarker[]> };
}

/**
 * The report's own filters, applied to raw rows the way loadFilteredState applies them to the
 * forensic timeline: the investigation window, and events the client marked false positive. Without
 * it a report section would put back the bytes and host names the rest of the report excludes.
 */
export async function reportRawFilter(
  src: ReportFilterSources,
  caseId: string,
): Promise<(row: { id: string; timestamp: string }) => boolean> {
  const window = src.scope ? await src.scope.load(caseId) : NO_SCOPE;
  const excluded = falsePositiveEventIds(src.falsePositives ? await src.falsePositives.load(caseId) : []);
  return (row) => inScope(row.timestamp, window) && !excluded.has(row.id.trim().toLowerCase());
}

/** The report section's summary: the filtered forensic rows the report renders, plus filtered raw rows. */
export async function loadReportDataLeaving(
  sources: DataLeavingSources & ReportFilterSources,
  caseId: string,
  forensic: readonly ForensicEvent[],
): Promise<DataLeavingSummary> {
  return loadDataLeaving(sources, caseId, { forensic, keepRaw: await reportRawFilter(sources, caseId) });
}
