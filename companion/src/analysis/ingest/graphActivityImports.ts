// Microsoft Graph request logs, the whole-file path (#3689) — a MicrosoftGraphActivityLogs or
// GraphAPIAuditEvents export small enough to read as one string. A large or gzipped one streams
// through cloudStreamImport.ts with the `graph` stream provider instead. Deterministic (no AI call).
// Each request is identified by its RequestId (cloudRecordIdentity.ts), the same in both tables, so
// importing both exports of one tenant, or the same file twice, does not count a request twice.

import {
  graphActivityNoteDetail,
  parseGraphActivity,
  GRAPH_ACTIVITY_SOURCE,
} from "../graphActivityImport.js";
import { readGraphActivityRecords } from "../graphActivityImport.js";
import { cloudRecordIdentity } from "../cloudRecordIdentity.js";
import { deltaSchema } from "../responseSchema.js";
import { describeJsonRepairs, jsonRepairNote } from "../tolerantJson.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";
import { recordParsedImport } from "./parsedDebug.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import {
  cloudRecordNote,
  planCloudRecords,
  recordCloudRecordDebug,
  settleCloudRecords,
} from "./cloudRecordIngest.js";

export async function importGraphActivity(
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
  const { records, repairs } = readGraphActivityRecords(text);
  const plan = await planCloudRecords(ctx, caseId, opts.idPrefix, () =>
    records.map((rec) => cloudRecordIdentity("graph-activity", rec)),
  );
  recordCloudRecordDebug(plan, opts.debug);
  const dedupNote = cloudRecordNote(plan);
  const parsedRaw = parseGraphActivity(text, {
    debug: opts.debug,
    records,
    repairs,
    recordGate: plan.gate,
    provenance: plan.provenance,
  });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  recordParsedImport(opts.debug, parsedRaw, parsedRaw.events.length, parsed.events.length);
  const extra = graphActivityNoteDetail(parsedRaw);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(
      ctx,
      caseId,
      opts,
      GRAPH_ACTIVITY_SOURCE,
      parsed.total,
      [dedupNote, extra, describeJsonRepairs(parsed.repairs)].filter(Boolean).join("; ") || undefined,
    );

  const raw = {
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [GRAPH_ACTIVITY_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Microsoft Graph activity import: ${parsed.events.length} event(s) from ${parsed.total} request record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (parsed.groups > parsed.kept ? `, ${parsed.groups - parsed.kept} group(s) over the cap` : "") +
      `, ${parsed.iocs.length} IOC(s)` +
      (extra ? `, ${extra}` : "") +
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
