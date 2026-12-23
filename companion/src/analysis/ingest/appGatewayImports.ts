// Azure Application Gateway access + WAF logs, the whole-file path (#3692) — an export small enough
// to read as one string. A large or gzipped one streams through cloudStreamImport.ts with the
// `azureappgateway` stream provider instead. Deterministic (no AI call). An access record is
// identified by gateway + transaction id and a WAF record by its content (cloudRecordIdentity.ts),
// so an identical re-import is dropped as a duplicate. Access rows are graded by the web-server
// Sigma pack when Sigma grading is on (#3719).
//
// The join across uploads (#3718): the parse is seeded with the WAF verdicts the case's forensic
// timeline holds (agwJoinSeed.ts), so an access file imported after its WAF file is graded as one
// upload; a WAF file imported second raises the stored requests in the merge chain (agwJoinMerge.ts),
// and its note counts the attack transactions no forensic request row lists.

import { overCapNote } from "./overCapNote.js";
import { appGatewayNoteDetail, parseAppGateway, AGW_ACCESS_SOURCE } from "../appGatewayImport.js";
import { readCloudRecords } from "../cloudRecords.js";
import { cloudRecordIdentity } from "../cloudRecordIdentity.js";
import { deltaSchema } from "../responseSchema.js";
import { describeJsonRepairs, jsonRepairNote } from "../tolerantJson.js";
import { applySeverityFloor } from "../severityFloor.js";
import { sigmaImportNote } from "../sigmaImportGrade.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { recordParsedImport } from "./parsedDebug.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { agwSeedNote, seedAgwJoin, unlistedAgwClause } from "./agwJoinSeed.js";
import {
  cloudRecordNote,
  planCloudRecords,
  recordCloudRecordDebug,
  settleCloudRecords,
} from "./cloudRecordIngest.js";

export async function importAppGateway(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    minSeverity?: Severity;
    debug?: ImportDebugRecorder;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const { records, repairs } = readCloudRecords(text);
  const plan = await planCloudRecords(ctx, caseId, opts.idPrefix, () =>
    records.map((rec) => cloudRecordIdentity("azure-app-gateway", rec)),
  );
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  // One Sigma snapshot for this whole import, taken before parsing (#2204, #3719).
  const sigma = ctx.opts.sigmaGrader?.snapshot();
  const seed = await seedAgwJoin(ctx.opts.stateStore, caseId);
  const parsedRaw = parseAppGateway(text, {
    seed: seed.verdicts,
    debug: opts.debug,
    records,
    repairs,
    recordGate: plan.gate,
    provenance: plan.provenance,
    sigma,
  });
  const sigmaNote = sigmaImportNote(sigma, parsedRaw.sigmaRowsMatched);
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  const unlisted = await unlistedAgwClause(
    ctx.opts.stateStore,
    caseId,
    parsedRaw.wafAttackKeys,
    parsed.events,
  );
  const extra = [appGatewayNoteDetail(parsedRaw), agwSeedNote(seed), unlisted].filter(Boolean).join(", ");
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(
      ctx,
      caseId,
      opts,
      AGW_ACCESS_SOURCE,
      parsed.total,
      [dedupNote, extra, describeJsonRepairs(parsed.repairs), sigmaNote.replace(/^; /, "")]
        .filter(Boolean)
        .join("; ") || undefined,
    );

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [AGW_ACCESS_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Azure Application Gateway import: ${parsed.events.length} event(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      overCapNote(parsed, opts.debug) +
      `, ${parsed.iocs.length} IOC(s)` +
      (extra ? `, ${extra}` : "") +
      sigmaNote +
      (dedupNote ? `, ${dedupNote}` : "") +
      jsonRepairNote(parsed.repairs),
    summary: "",
  };
  const delta = deltaSchema.parse(raw);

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
