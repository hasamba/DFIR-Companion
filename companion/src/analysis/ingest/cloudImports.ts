import { overCapNote } from "./overCapNote.js";
import {
  cloudRecordNote,
  planCloudRecords,
  recordCloudRecordDebug,
  settleCloudRecords,
} from "./cloudRecordIngest.js";
import { parseAzureStorageLogGated, type AzureStorageLogImportOptions } from "../azureStorageLogImport.js";
import { parseK8sAuditGated, type K8sAuditImportOptions } from "../k8sAuditImport.js";
import {
  extractM365Records,
  m365RecordIdentities,
  parseM365Audit,
  type M365ImportOptions,
} from "../m365Import.js";
import { parseOktaSystemLogGated, type OktaImportOptions } from "../oktaImport.js";
import {
  parseMdeHunting,
  mdeSignInIdentities,
  MDE_HUNTING_SOURCE,
  type MdeHuntingImportOptions,
} from "../mdeHuntingImport.js";
import type { GoogleWorkspaceImportOptions } from "../googleWorkspaceImport.js";
import { parseGoogleWorkspaceReportGated } from "../googleWorkspaceParse.js";
import {
  finishLedgerPlan,
  ledgerClauses,
  ledgerOpt,
  planLogRecords,
  saveAndSettle,
} from "./logRecordIngest.js";
import { caseAttackerAddresses } from "./caseAttackerAddresses.js";
import { parseHindsight, type HindsightImportOptions } from "../hindsightImport.js";
import { parseMacos, type MacosImportOptions } from "../macosImport.js";
import { parseLeappTsv, type LeappImportOptions } from "../mobileLeappImport.js";
import { parseOsqueryLog, type OsqueryImportOptions } from "../osqueryImport.js";
import { readMdeHuntingRecords, mdeHuntingCsvTimeNote } from "../mdeHuntingRecords.js";
import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import { type InvestigationState, type Severity } from "../stateTypes.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, crossUploadSprayRows, abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { recordParsedImport } from "./parsedDebug.js";
import { sigmaImportNote } from "../sigmaImportGrade.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { CloudCoverageDraft } from "../cloudCoverage.js";
import type { WeaknessFile } from "../awsAccountWeakness.js";
import { describeJsonRepairs, jsonRepairNote } from "../tolerantJson.js";
import { undatedRowsNote } from "../m365ExportAdapters.js";
import { undatedTimeClause, undatedTimeNote } from "../undatedTime.js";
import { mfaFatigueRows } from "./mfaFatigueRows.js";
import { mfaSkipRows } from "./mfaSkipRows.js";
import { fatigueSpan } from "./mfaFatigueRows.js";
import { signInEpisodeId, signInAfterFailuresRows } from "./signInAfterFailuresRows.js";

/** What the four cloud/identity importers return beside the state (#1063) — coverage lives
 * outside InvestigationState, so it travels beside it rather than inside the delta. */
export interface ImportWithCoverage {
  state: InvestigationState;
  coverage: CloudCoverageDraft[];
  /** CloudTrail only (#2560): this upload's account-weakness draft, folded per case by the pipeline. */
  weaknesses?: WeaknessFile;
}

/**
 * Cloud control-plane and fleet-query sources.
 *
 * Moved from AnalysisPipeline (#384). Each of these was a method; each is now a free function
 * taking an ImportContext, which is the small set of collaborators an importer is allowed to use.
 * The pipeline keeps a one-line delegation per importer, so callers are unchanged.
 */

// Import Microsoft 365 Unified Audit Log + Entra ID (sign-in / directory audit) data.
// Deterministic (no AI call): each record is classified (UAL / sign-in / audit) and mapped,
// severity derived from the operation (BEC tradecraft) or Entra's own risk verdict; the
// source IP becomes an IOC and the UPN is surfaced for the asset graph.
export async function importM365(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "m3") so ids never collide
    importedAt: string;
    m365?: M365ImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<ImportWithCoverage> {
  // One Sigma snapshot for this whole import, taken before parsing (#2204).
  const sigma = ctx.opts.sigmaGrader?.snapshot();
  // Dedup against the case's record ledger BEFORE aggregation (#2301).
  const prepared = extractM365Records(text);
  const plan = await planCloudRecords(ctx, caseId, opts.idPrefix, () =>
    m365RecordIdentities(prepared.normalized),
  );
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  const parsedRaw = parseM365Audit(text, {
    ...opts.m365,
    debug: opts.debug,
    sigma,
    prepared,
    recordGate: plan.gate,
    provenance: plan.provenance,
    attackerAddresses: await caseAttackerAddresses(ctx, caseId), // #4008
  });

  // Cross-upload password-spray pass (#1104) — see importEcar's identical comment. The sign-in
  // observations (#2301) are what the store keeps, MFA interruptions included.
  const { events: crossRows, retentionNote } = await crossUploadSprayRows(
    ctx,
    caseId,
    opts,
    parsedRaw.sprayCandidates,
    {
      source: "Microsoft 365",
      importer: "m365",
      mappingVersion: "m365-spray-cross-v1",
    },
    parsedRaw.signInObservations,
  );
  // MFA fatigue (#2306): read back from the store the spray pass just appended to — this import's
  // sign-ins (Info successes included) joined with earlier imports', never the super-timeline.
  const { events: fatigueRows } = await mfaFatigueRows(
    ctx,
    caseId,
    opts.idPrefix,
    parsedRaw.signInObservations,
  );
  // MFA skipped through a trusted named location (#4011), over the same store.
  const skipRows = await mfaSkipRows(ctx, caseId, opts.idPrefix, {
    own: parsedRaw.signInObservations,
    stated: parsedRaw.namedLocations,
    span: fatigueSpan(parsedRaw.signInObservations),
  });
  const { events: takeoverRows } = await signInAfterFailuresRows(
    ctx,
    caseId,
    opts.idPrefix,
    parsedRaw.signInObservations,
  );
  const derived = [...crossRows, ...fatigueRows, ...skipRows, ...takeoverRows];
  const parsed = {
    ...parsedRaw,
    events: applySeverityFloor([...parsedRaw.events, ...derived], opts.minSeverity),
  };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length + derived.length, parsed.events.length);
  if (crossRows.length > 0) opts.debug?.fallback("cross_upload_spray", crossRows.length);
  if (fatigueRows.length > 0) opts.debug?.fallback("mfa_fatigue", fatigueRows.length);
  if (takeoverRows.length > 0) opts.debug?.fallback("signin_after_failures", takeoverRows.length);
  // An upload whose only output is principal names (#2490: Info sign-ins, re-uploaded records) still saves them.
  if (
    parsed.events.length === 0 &&
    parsed.iocs.length === 0 &&
    !parsed.principalNames.length &&
    !parsed.namedLocations.length
  )
    return {
      state: await noteEmptyImport(
        ctx,
        caseId,
        opts,
        "Microsoft 365",
        parsed.total,
        [
          dedupNote,
          retentionNote,
          describeJsonRepairs(parsed.repairs),
          undatedRowsNote(parsed.undatedRows).slice(2),
          undatedTimeClause(parsed.undatedTimes ?? 0),
        ]
          .filter(Boolean)
          .join("; ") || undefined,
      ),
      coverage: parsed.coverage,
    };

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      // A fatigue row keeps its stable id, so a re-emitted episode upserts its one row (#2306).
      id: signInEpisodeId(e) ?? `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Microsoft 365"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Microsoft 365 import (${parsed.format}): ${parsed.kept} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length + derived.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)` +
      sigmaImportNote(sigma, parsedRaw.sigmaRowsMatched) +
      (dedupNote ? `, ${dedupNote}` : "") +
      (retentionNote ? `; ${retentionNote}` : "") +
      jsonRepairNote(parsed.repairs) +
      undatedRowsNote(parsed.undatedRows) +
      undatedTimeNote(parsed.undatedTimes),
    summary: "",
    ...(parsed.principalNames.length ? { principalNames: parsed.principalNames } : {}),
    ...(parsed.namedLocations.length ? { namedLocations: parsed.namedLocations } : {}),
  };
  const delta = deltaSchema.parse(raw);

  const state = await ctx.withStateLock(caseId, async () => {
    abortIfCancelled(opts.signal);
    const s = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return s;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, parsed.events, opts.debug);
  return { state, coverage: parsed.coverage };
}

// Import an Okta System Log export. Deterministic (no AI call): severity is derived from the
// eventType, never from Okta's own INFO/WARN field, which grades operational importance to an admin
// rather than maliciousness to an investigator. Sibling of importM365 — same shape, other IdP.
export async function importOkta(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "ok") so ids never collide
    importedAt: string;
    okta?: OktaImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button)
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  // Classified against the case's record ledger before aggregation (#3361): an overlapping export adds
  // only the records the case does not hold yet. The ledger is settled after the save.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseOktaSystemLogGated(text, {
    ...opts.okta,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Okta", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "okta", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Okta"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Okta import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)` +
      clauses,
    summary: "",
  };
  return saveAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import a Microsoft 365 Defender / Defender XDR advanced-hunting export (#2097). Deterministic (no
// AI call): plain rows default Low; DCSync-shaped replication, AD FS DKM reads, Domain Admins
// enumeration and delegated permission grants are graded up by mdeHuntingImport.ts, as are Defender
// detections, offensive tools (#3707) and process creations whose command line the shared command
// tables grade (#3744).
export async function importMdeHunting(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    mdehunting?: MdeHuntingImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  // Sign-in rows (#3688) dedupe against the case's record ledger BEFORE aggregation, so the old and
  // new names of one sign-in table — in one file or two — never put the same sign-in in twice.
  // JSON, NDJSON or the portal's CSV Export (#3714), read once for the ledger and the mappers.
  const read = readMdeHuntingRecords(text);
  const records = read.records;
  const timeNote = mdeHuntingCsvTimeNote(read);
  let positions: ReadonlyMap<number, number> = new Map();
  const plan = await planCloudRecords(ctx, caseId, opts.idPrefix, () => {
    const signIns = mdeSignInIdentities(records);
    positions = signIns.positions;
    return signIns.identities;
  });
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  const parsedRaw = parseMdeHunting(text, {
    ...opts.mdehunting,
    debug: opts.debug,
    records,
    recordGate: plan.gate,
    signInPositions: positions,
    provenance: plan.provenance,
  });
  // User sign-ins feed cross-upload spray and MFA fatigue exactly as Graph sign-ins do (#3713):
  // stored as Entra ("m365") observations, so both sources pair in one store.
  const { events: crossRows, retentionNote } = await crossUploadSprayRows(
    ctx,
    caseId,
    opts,
    parsedRaw.sprayCandidates,
    { source: MDE_HUNTING_SOURCE, importer: "mdehunting", mappingVersion: "mde-spray-cross-v1" },
    parsedRaw.signInObservations,
  );
  const { events: fatigueRows } = await mfaFatigueRows(
    ctx,
    caseId,
    opts.idPrefix,
    parsedRaw.signInObservations,
  );
  const skipRows = await mfaSkipRows(ctx, caseId, opts.idPrefix, {
    own: parsedRaw.signInObservations,
    stated: [],
    span: fatigueSpan(parsedRaw.signInObservations),
  });
  const { events: takeoverRows } = await signInAfterFailuresRows(
    ctx,
    caseId,
    opts.idPrefix,
    parsedRaw.signInObservations,
  );
  const derived = [...crossRows, ...fatigueRows, ...skipRows, ...takeoverRows];
  const parsed = {
    ...parsedRaw,
    events: applySeverityFloor([...parsedRaw.events, ...derived], opts.minSeverity),
  };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length + derived.length, parsed.events.length);
  if (crossRows.length > 0) opts.debug?.fallback("cross_upload_spray", crossRows.length);
  if (fatigueRows.length > 0) opts.debug?.fallback("mfa_fatigue", fatigueRows.length);
  if (takeoverRows.length > 0) opts.debug?.fallback("signin_after_failures", takeoverRows.length);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(
      ctx,
      caseId,
      opts,
      "Defender advanced hunting",
      parsed.total,
      [dedupNote, retentionNote].filter(Boolean).join("; ") || undefined,
    );

  const delta = deltaSchema.parse({
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      // A fatigue row keeps its stable id, so a re-emitted episode upserts its one row (#2306).
      id: signInEpisodeId(e) ?? `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [MDE_HUNTING_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Defender advanced hunting import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length + derived.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)` +
      (dedupNote ? `, ${dedupNote}` : "") +
      (retentionNote ? `; ${retentionNote}` : "") +
      (timeNote ? `; ${timeNote}` : "") +
      (parsedRaw.undatedTimes ? `; ${undatedTimeClause(parsedRaw.undatedTimes)}` : ""),
    summary: "",
  });

  const state = await ctx.withStateLock(caseId, async () => {
    const s = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return s;
  });
  await settleCloudRecords(ctx, caseId, plan, opts, parsed.events, opts.debug);
  return state;
}

// Import Azure Storage resource diagnostic logs (#931 item 4) — the data-plane half of the
// storage key→read correlation. Deterministic (no AI call).
export async function importAzureStorageLog(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    azureStorageLog?: AzureStorageLogImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  // Classified against the case's record ledger before aggregation (#3361), settled after the save.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseAzureStorageLogGated(text, {
    ...opts.azureStorageLog,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Azure Storage Logs", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "azure-storage", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Azure Storage Logs"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Azure Storage log import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)` +
      clauses +
      (parsedRaw.undatedTimes ? `; ${undatedTimeClause(parsedRaw.undatedTimes)}` : ""),
    summary: "",
  };
  return saveAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import a Google Workspace Admin SDK Reports export. Deterministic (no AI call). One activity
// record can carry several events, so the parser fans them out — `total` counts records read while
// the timeline gets one row per event.
export async function importGoogleWorkspace(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "gw") so ids never collide
    importedAt: string;
    gws?: GoogleWorkspaceImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<ImportWithCoverage> {
  // One Sigma snapshot for this whole import, taken before parsing (#2204, #2522).
  const sigma = ctx.opts.sigmaGrader?.snapshot();
  // Classified against the case's record ledger before aggregation (#3361), settled after the save.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseGoogleWorkspaceReportGated(text, {
    ...opts.gws,
    debug: opts.debug,
    sigma,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return {
      state: await noteEmptyImport(
        ctx,
        caseId,
        opts,
        "Google Workspace",
        parsed.total,
        dedupNote || undefined,
      ),
      coverage: parsed.coverage,
    };
  const clauses = await ledgerClauses(ctx, caseId, "google-workspace", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Google Workspace"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Google Workspace import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)` +
      sigmaImportNote(sigma, parsedRaw.sigmaRowsMatched) +
      clauses +
      undatedTimeNote(parsedRaw.undatedTimes),
    summary: "",
  };
  const state = await saveAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
  return { state, coverage: parsed.coverage };
}

// Import Hindsight browser-artifact output. Deterministic (no AI call). Every row lands at Info —
// browser artifacts are evidence, not verdicts; see hindsightImport.ts for why grading them here
// would invent a conclusion the artifact cannot support.
export async function importHindsight(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "hs") so ids never collide
    importedAt: string;
    hindsight?: HindsightImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const parsedRaw = parseHindsight(text, { ...opts.hindsight, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Hindsight", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Hindsight"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Hindsight import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} row(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)`,
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return ctx.withStateLock(caseId, async () => {
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}

// Import macOS host artifacts (unified log JSON or an LSQuarantine CSV dump). Deterministic, no AI
// call, every row Info — see macosImport.ts for why a quarantine record is provenance, not a verdict.
export async function importMacos(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "mc") so ids never collide
    importedAt: string;
    macos?: MacosImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const parsedRaw = parseMacos(text, { ...opts.macos, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "macOS", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["macOS"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `macOS import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)`,
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return ctx.withStateLock(caseId, async () => {
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}

// Import one iLEAPP/ALEAPP TSV artifact export. Deterministic, no AI call, every row Info. The
// filename is load-bearing: LEAPP names the file after the artifact, and it is the only place a
// bare TSV records what it is.
export async function importLeapp(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "lp") so ids never collide
    importedAt: string;
    filename?: string;
    leapp?: LeappImportOptions;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
    signal?: AbortSignal; // #2425: the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const parsedRaw = parseLeappTsv(text, opts.filename ?? opts.label, { ...opts.leapp, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "LEAPP", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["LEAPP"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `LEAPP import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} row(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      // A row with no usable time cell is kept undated (#932 item 12); the note says how many, so
      // "why is this one (undated)?" has an answer in the import record.
      (parsed.undated > 0 ? `, ${parsed.undated} undated` : "") +
      `, ${parsed.iocs.length} IOC(s)` +
      // The origin registry's coverage (#988): how many rows it could read, how many it could not.
      `; origin registry ${parsed.origin.registry}: ${parsed.origin.schemaMatches} row(s) covered, ${parsed.origin.headersDiffer} headers differ, ${parsed.origin.notCovered} not covered, ${parsed.origin.excluded} excluded`,
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return ctx.withStateLock(caseId, async () => {
    abortIfCancelled(opts.signal);
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}

// Import Kubernetes API-server audit logs (audit.k8s.io). Deterministic (no AI call): each audit
// Event → a forensic event whose severity is derived from the (verb, resource, subresource) tuple
// (pod exec/attach, secret access, RBAC change, privileged-pod create, anonymous access), Info by
// default. Source IP → IOC. Tagged Kubernetes Audit.
export async function importK8sAudit(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "k3") so ids never collide
    importedAt: string;
    k8s?: K8sAuditImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  // Classified against the case's record ledger before aggregation (#3361), settled after the save.
  const ledgerPlan = planLogRecords(ctx, caseId, opts.idPrefix);
  const parsedRaw = await parseK8sAuditGated(text, {
    ...opts.k8s,
    debug: opts.debug,
    ...ledgerOpt(ledgerPlan),
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  const { result: plan, dedupNote } = finishLedgerPlan(ledgerPlan, opts.debug);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Kubernetes audit", parsed.total, dedupNote || undefined);
  const clauses = await ledgerClauses(ctx, caseId, "k8s-audit", dedupNote, parsed.events);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["Kubernetes Audit"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Kubernetes audit import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)` +
      clauses,
    summary: "",
  };
  return saveAndSettle(ctx, caseId, deltaSchema.parse(raw), plan, parsed.events, opts);
}

// Import osquery scheduled-query result logs (differential `columns` rows + `snapshot` sets).
// Deterministic (no AI call): Info-by-default endpoint telemetry, with a conservative tradecraft
// bump on a command-line column; columns → IOCs (path/hash/ip/process). Tagged osquery.
export async function importOsquery(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import (e.g. "o3") so ids never collide
    importedAt: string;
    osquery?: OsqueryImportOptions;
    minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const parsedRaw = parseOsqueryLog(text, { ...opts.osquery, debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "osquery", parsed.total);

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : ["osquery"],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `osquery import (${parsed.format}): ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed) +
      `, ${parsed.iocs.length} IOC(s)`,
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

  return ctx.withStateLock(caseId, async () => {
    const state = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return state;
  });
}
