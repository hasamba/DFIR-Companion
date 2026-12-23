// Import Azure Network Watcher traffic analytics exports (#3693): NTANetAnalytics flows,
// NTAIpDetails threat intelligence, NTATopologyDetails reference rows. Deterministic (no AI call).
// A small upload is parsed from its text; a large one is read from the stored file one line at a time
// (routes/importWindowsLogStream.ts decides). Both are gated against the case's record ledger and
// committed through the Azure VNet flow import's own plan -> merge -> settle lifecycle.
//
// The threat join across uploads (#3724): the parse is seeded with the threat addresses the case holds
// (azureThreatSeed.ts), and an import that brings threat rows promotes the earlier flows they mark
// from the super-timeline (azureThreatPromote.ts); flows already in the forensic timeline are raised by
// the merge chain (azureThreatMerge.ts).

import { parseAzureTraffic, parseAzureTrafficFile } from "../azureTrafficFile.js";
import { AZURE_TRAFFIC_SOURCE, type AzureTrafficParseResult } from "../azureTrafficAnalytics.js";
import { deltaSchema } from "../responseSchema.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { describeFloor } from "./floorNote.js";
import { abortIfCancelled, noteEmptyImport } from "./importState.js";
import {
  floorKept,
  infoOverflow,
  overflowClause,
  prepareOverflow,
  type OverflowWrite,
} from "./azureTrafficOverflow.js";
import type { ImportContext } from "./importContext.js";
import { recordCounts, recordParsedImport } from "./parsedDebug.js";
import { seedKnownThreats, threatSeedNote, type ThreatSeed } from "./azureThreatSeed.js";
import { promoteThreatFlows, threatPromotionNote } from "./azureThreatPromote.js";
import { threatIntelOf } from "../azureThreatMerge.js";
import {
  finishLedgerPlan,
  ledgerClauses,
  ledgerOpt,
  planLogRecords,
  saveAndSettle,
  type LogRecordPlan,
} from "./logRecordIngest.js";

export interface AzureTrafficImportOptions {
  label: string;
  idPrefix: string;
  importedAt: string;
  minSeverity?: Severity;
  debug?: ImportDebugRecorder;
  onProgress?: (done: number, total: number) => void | Promise<void>;
  signal?: AbortSignal;
}

export async function importAzureTraffic(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: AzureTrafficImportOptions,
): Promise<InvestigationState> {
  const plan = planLogRecords(ctx, caseId, opts.idPrefix);
  const seed = await seedKnownThreats(ctx.opts.stateStore, caseId);
  const parsed = await parseAzureTraffic(text, { ...ledgerOpt(plan), knownThreats: seed.threats });
  return commitAzureTraffic(ctx, caseId, parsed, plan, seed, opts);
}

/** The same import read from the stored evidence file, one line at a time. */
export async function importAzureTrafficFile(
  ctx: ImportContext,
  caseId: string,
  storedPath: string,
  opts: AzureTrafficImportOptions & { startBatch?: number },
): Promise<InvestigationState> {
  if ((opts.startBatch ?? 0) >= 1) {
    // A resumed job whose one batch already committed.
    await opts.onProgress?.(1, 1);
    return ctx.opts.stateStore.load(caseId);
  }
  const plan = planLogRecords(ctx, caseId, opts.idPrefix);
  const seed = await seedKnownThreats(ctx.opts.stateStore, caseId);
  const parsed = await parseAzureTrafficFile(
    storedPath,
    { ...ledgerOpt(plan), knownThreats: seed.threats },
    { signal: opts.signal },
  );
  return commitAzureTraffic(ctx, caseId, parsed, plan, seed, opts);
}

const plural = (n: number, one: string): string => `${n} ${one}`;

/** What was read but not imported, named so "N events" is never read as "N rows". */
function detailOf(p: AzureTrafficParseResult, overflow: OverflowWrite | undefined): string {
  return [
    p.statusRows ? plural(p.statusRows, "status row(s) skipped (no flow fields)") : "",
    p.topologyRows ? plural(p.topologyRows, "NTATopologyDetails row(s) skipped (reference data)") : "",
    p.ipRows - p.threatRows > 0
      ? plural(p.ipRows - p.threatRows, "NTAIpDetails row(s) without a threat type (reference data)")
      : "",
    p.otherRows ? plural(p.otherRows, "record(s) of no traffic analytics table skipped") : "",
    p.malformed ? plural(p.malformed, "malformed row(s)") : "",
    p.groupOverflow ? plural(p.groupOverflow, "flow observation(s) past the group bound not held") : "",
    overflowClause(p.overCap, overflow),
  ]
    .filter(Boolean)
    .join(", ");
}

/** The delta's IOCs and kept events; the note is added once the over-cap write is known. */
function deltaBody(parsed: AzureTrafficParseResult, idPrefix: string) {
  return {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({
      id: `${idPrefix}i${i + 1}`,
      type: c.type,
      value: c.value,
      ...(c.note ? { note: c.note.slice(0, 500) } : {}), // the Azure threat verdict
      ...(c.provenance ? { provenance: c.provenance } : {}),
    })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: e.id || `${idPrefix}e${i + 1}`, // a fleet summary keeps its stable id (#3829)
      sources: e.sources?.length ? e.sources : [AZURE_TRAFFIC_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    summary: "",
  };
}

/**
 * #3725: the ordinary groups past the cap go to the super-timeline. The kept delta and the rows are
 * shaped (and so validated) first; the write is the commit point, after which a Cancel is ignored
 * (the sandbox lab-row precedent, platformImports.ts).
 */
async function writeOverflow(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: AzureTrafficParseResult,
  body: ReturnType<typeof deltaBody>,
  opts: AzureTrafficImportOptions,
): Promise<OverflowWrite | undefined> {
  const over = infoOverflow(parsedRaw.events, parsedRaw.overflow, opts.minSeverity);
  if (!over.rows.length && !over.floored) return undefined;
  deltaSchema.parse({ ...body, timelineNote: "" });
  const pending = prepareOverflow(ctx, over.rows, over.floored, {
    idPrefix: opts.idPrefix,
    label: opts.label,
    source: AZURE_TRAFFIC_SOURCE,
    importedAt: opts.importedAt,
    signal: opts.signal,
  });
  abortIfCancelled(opts.signal);
  return pending.write(caseId, body.forensicEvents.length);
}

async function commitAzureTraffic(
  ctx: ImportContext,
  caseId: string,
  parsedRaw: AzureTrafficParseResult,
  plan: LogRecordPlan,
  seed: ThreatSeed,
  opts: AzureTrafficImportOptions,
): Promise<InvestigationState> {
  // One floor decision for the kept rows and the over-cap rows (#3757).
  const parsed = { ...parsedRaw, events: floorKept(parsedRaw.events, parsedRaw.overflow, opts.minSeverity) };
  // Earlier flows the threat rows entering the forensic timeline now mark (#3724): the one raw read.
  const promoted = await promoteThreatFlows(
    { superTimeline: ctx.opts.superTimelineStore, forensic: ctx.opts.stateStore },
    caseId,
    parsed.events.filter((e) => threatIntelOf(e) !== null),
    opts.signal,
  );
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  recordCounts(opts.debug, "skipped", [
    ["status_row", parsed.statusRows],
    ["topology_reference_row", parsed.topologyRows],
    ["ip_reference_row", parsed.ipRows - parsed.threatRows],
    ["not_traffic_analytics", parsed.otherRows],
    ["malformed_record", parsed.malformed],
    ["group_bound", parsed.groupOverflow],
  ]);
  const { result, dedupNote } = finishLedgerPlan(plan, opts.debug);
  const body = deltaBody(parsed, opts.idPrefix);
  const overflow = await writeOverflow(ctx, caseId, parsedRaw, body, opts);
  if (overflow?.retained) opts.debug?.observed("over_cap_in_super", overflow.retained);
  const detail = detailOf(parsed, overflow);
  if (
    parsed.events.length === 0 &&
    parsed.iocs.length === 0 &&
    !overflow?.written &&
    promoted.events.length === 0
  ) {
    const floored = parsedRaw.events.length - parsed.events.length;
    const floorNote = floored ? `${floored} event(s) below the severity floor` : "";
    const empty = [floorNote, detail, dedupNote].filter(Boolean).join(", ");
    return noteEmptyImport(ctx, caseId, opts, AZURE_TRAFFIC_SOURCE, parsed.total, empty || undefined);
  }
  const clauses = await ledgerClauses(ctx, caseId, "azure-traffic-analytics", dedupNote, parsed.events);
  const timelineNote =
    `Azure traffic analytics import: ${parsed.events.length} event(s) from ${parsed.total} record(s) ` +
    `(${parsed.flowRows} flow row(s) as ${parsed.pairs} observed pair(s) in ${parsed.groups} group(s), ` +
    `${parsed.threatRows} threat-marked IP row(s))` +
    describeFloor(parsedRaw.events.length, parsed.events.length) +
    (detail ? `, ${detail}` : "") +
    `, ${parsed.iocs.length} IOC(s). Flows are grouped per capturing NIC, flow tuple and UTC day; bytes ` +
    `are summed over the group's intervals; bulk traffic from most hosts to one external address in a day ` +
    `is graded as a fleet pattern (each host Low, one summary row) within this upload only; ` +
    `VM names are Azure's own annotation; a threat verdict is ` +
    `traffic analytics' (MaliciousFlow, or an NTAIpDetails row in this file or already in the case; ` +
    `a graded flow an earlier import left over the event cap, or one under the severity floor, cannot be ` +
    `re-graded)` +
    threatSeedNote(seed) +
    threatPromotionNote(promoted) +
    clauses +
    ".";
  // The ledger marks seen what reached the case: the kept events and the over-cap rows written.
  const settled = [...parsed.events, ...(overflow?.settled ?? [])];
  // Earlier flows promoted from the super-timeline keep their own ids and are not this import's records.
  const forensicEvents = [...body.forensicEvents, ...promoted.events];
  const delta = deltaSchema.parse({ ...body, forensicEvents, timelineNote });
  return saveAndSettle(ctx, caseId, delta, result, settled, opts);
}
