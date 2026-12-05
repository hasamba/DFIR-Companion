// The old-import overlap notice (#3294 §3). The record ledger only knows records imported since
// duplicate tracking shipped; an import made before it left no fingerprints, so a new import that
// overlaps it may count the shared window twice. This finds such overlaps and words them for the
// import result:
//
//   overlaps an import made before duplicate tracking (2026-03-01 11:00–11:59 UTC); counts in that
//   window may be doubled
//
// For each device the new import kept rows for (the event's `asset`, compared case-insensitively;
// unset matches unset), the import's window is [first time, last time]. An existing event is a legacy
// overlap when it comes from the same importer (its source label), the same device, its span
// [timestamp, endTimestamp ?? timestamp] overlaps the window, and it carries no log-ledger
// provenance group (Hayabusa / Chainsaw: no provenance group at all). Both the forensic timeline and the super-timeline are scanned — legacy rows of
// these importers are mostly Info, which lives in the super-timeline.
//
// ANALYST-FACING TEXT ONLY. The super-timeline is read here to write one sentence of the import note
// a person reads; nothing it reads reaches a model, a prompt, a synthesis or the forensic timeline
// (forensicBoundary.test.ts pins this module to `collect` and to no AI import).

import type { ForensicEvent } from "../stateTypes.js";
import type { SiemEvent } from "../siemImport.js";
import { logLedgerGroup, type LogRecordImporter } from "../logRecordIdentity.js";
import type { ImportContext } from "./importContext.js";

type Spanned = Pick<
  ForensicEvent,
  "timestamp" | "endTimestamp" | "asset" | "sources" | "canonical" | "description"
>;
interface Interval {
  start: number;
  end: number;
}

const SOURCE_LABEL: Record<Exclude<LogRecordImporter, "zeek-conn">, string> = {
  fortigate: "FortiGate",
  panos: "PAN-OS",
  asa: "Cisco ASA",
  syslog: "Syslog",
  "aws-vpc-flow": "AWS VPC Flow Logs",
  "azure-vnet-flow": "Azure virtual network flow logs",
  okta: "Okta",
  "google-workspace": "Google Workspace",
  "k8s-audit": "Kubernetes Audit",
  "azure-storage": "Azure Storage Logs",
  crowdstrike: "CrowdStrike Falcon",
  wazuh: "Wazuh",
  "security-onion": "Security Onion",
  journald: "journald",
  auditd: "auditd",
  hayabusa: "Hayabusa",
  chainsaw: "Chainsaw",
  snort: "Snort",
  "combined-log": "Web Access Log",
  falco: "Falco",
  sysdig: "sysdig",
  "srum-network": "SRUM",
};
const MAX_LISTED = 3;

/** Does the event come from this importer? Zeek: flow rows only (not dns/tls/http rows, also "Zeek"). */
export function fromImporter(
  importer: LogRecordImporter,
  e: Pick<Spanned, "sources" | "canonical"> & Partial<Pick<Spanned, "description">>,
): boolean {
  // A "SRUM total" row is the KAPE import's per-file summary, never a ledger record (#3361).
  if (importer === "srum-network" && e.description?.startsWith("SRUM total:")) return false;
  if (importer !== "zeek-conn") return e.sources?.includes(SOURCE_LABEL[importer]) === true;
  return (
    e.sources?.includes("Zeek") === true &&
    (e.canonical?.evidence.rawRecords ?? []).some((r) => r.source === "zeek-conn")
  );
}

const deviceOf = (e: Pick<Spanned, "asset">): string => (e.asset ?? "").toLowerCase();

function spanOf(e: Pick<Spanned, "timestamp" | "endTimestamp">): Interval | null {
  const start = Date.parse(e.timestamp);
  const end = e.endTimestamp ? Date.parse(e.endTimestamp) : start;
  return Number.isFinite(start) && Number.isFinite(end) ? { start, end: Math.max(start, end) } : null;
}

/** The new import's window per device. */
export function importWindows(
  importer: LogRecordImporter,
  events: readonly Spanned[],
): Map<string, Interval> {
  const out = new Map<string, Interval>();
  for (const e of events) {
    const span = fromImporter(importer, e) ? spanOf(e) : null;
    if (!span) continue;
    const prev = out.get(deviceOf(e));
    out.set(
      deviceOf(e),
      prev ? { start: Math.min(prev.start, span.start), end: Math.max(prev.end, span.end) } : span,
    );
  }
  return out;
}

// Hayabusa and Chainsaw rows are ledgered under a plain group, not a log- one (#3361, see
// planLogRecords): for them any provenance group marks a tracked import.
const PLAIN_GROUP_IMPORTERS: ReadonlySet<LogRecordImporter> = new Set(["hayabusa", "chainsaw"]);
const trackedGroup = (importer: LogRecordImporter, group: string | undefined): boolean =>
  PLAIN_GROUP_IMPORTERS.has(importer) ? !!group : !!logLedgerGroup(group);

/** The overlap of a legacy event with its device's window, or null. */
export function legacyOverlap(
  importer: LogRecordImporter,
  windows: ReadonlyMap<string, Interval>,
  e: Spanned & Pick<ForensicEvent, "sourceRecords">,
): Interval | null {
  if (trackedGroup(importer, e.sourceRecords?.group) || !fromImporter(importer, e)) return null;
  const window = windows.get(deviceOf(e));
  const span = window ? spanOf(e) : null;
  if (!window || !span) return null;
  const start = Math.max(window.start, span.start);
  const end = Math.min(window.end, span.end);
  return start <= end ? { start, end } : null;
}

/** Intervals sorted by start, merged where they touch. */
export function mergeIntervals(intervals: readonly Interval[]): Interval[] {
  const out: Interval[] = [];
  for (const iv of [...intervals].sort((a, b) => a.start - b.start)) {
    const last = out[out.length - 1];
    if (last && iv.start <= last.end)
      out[out.length - 1] = { start: last.start, end: Math.max(last.end, iv.end) };
    else out.push(iv);
  }
  return out;
}

// "2026-03-01 11:00–11:59 UTC"; the end carries its own date when it falls on a later day.
function formatInterval({ start, end }: Interval): string {
  const [sDay, sTime] = new Date(start).toISOString().slice(0, 16).split("T");
  const [eDay, eTime] = new Date(end).toISOString().slice(0, 16).split("T");
  return `${sDay} ${sTime}–${eDay === sDay ? "" : `${eDay} `}${eTime} UTC`;
}

/** The import-note clause for these overlap windows, or "" when there are none. */
export function overlapClause(overlaps: readonly Interval[]): string {
  const merged = mergeIntervals(overlaps);
  if (!merged.length) return "";
  const listed = merged.slice(0, MAX_LISTED).map(formatInterval).join(", ");
  const more = merged.length > MAX_LISTED ? ` and ${merged.length - MAX_LISTED} more` : "";
  return `overlaps an import made before duplicate tracking (${listed}${more}); counts in that window may be doubled`;
}

/**
 * The clause for one import, or "". Runs only with a ledger wired (otherwise nothing is tracked and
 * every import would look like a legacy one) and only when the import kept rows. One scan per import.
 */
export async function legacyOverlapNote(
  ctx: ImportContext,
  caseId: string,
  importer: LogRecordImporter,
  kept: readonly SiemEvent[],
  signal?: AbortSignal,
): Promise<string> {
  if (!ctx.opts.cloudRecordStore) return "";
  const windows = importWindows(importer, kept);
  if (!windows.size) return "";
  const state = await ctx.opts.stateStore.load(caseId).catch(() => null);
  const pick = (e: ForensicEvent): Interval | undefined => legacyOverlap(importer, windows, e) ?? undefined;
  const fromForensic = (state?.forensicTimeline ?? []).flatMap((e) => pick(e) ?? []);
  const fromSuper = await superOverlaps(ctx, caseId, windows, pick, signal);
  return overlapClause([...fromForensic, ...fromSuper]);
}

// A grouped legacy row can start before the import's first record and still overlap it. Rows that
// started more than this long before are not looked at: the scan stays bounded by the import's span
// instead of reading the whole raw record.
const LEGACY_LOOKBACK_MS = 24 * 60 * 60 * 1000;
const SUPER_PAGE = 1000;

/** The overlaps among super-timeline rows that start inside the import's span (plus the look-back). */
async function superOverlaps(
  ctx: ImportContext,
  caseId: string,
  windows: ReadonlyMap<string, Interval>,
  pick: (e: ForensicEvent) => Interval | undefined,
  signal?: AbortSignal,
): Promise<Interval[]> {
  const store = ctx.opts.superTimelineStore;
  if (!store) return [];
  const spans = [...windows.values()];
  const from = new Date(Math.min(...spans.map((w) => w.start)) - LEGACY_LOOKBACK_MS).toISOString();
  const to = new Date(Math.max(...spans.map((w) => w.end))).toISOString();
  const out: Interval[] = [];
  for (let cursor: number | undefined; ;) {
    signal?.throwIfAborted();
    const page = await store.queryIndexed(caseId, {
      from,
      to,
      cursor,
      limit: SUPER_PAGE,
      includeTotal: false,
    });
    out.push(...page.entities.flatMap((e) => pick(e) ?? []));
    if (page.nextCursor === null || !page.entities.length) return out;
    cursor = page.nextCursor;
  }
}
