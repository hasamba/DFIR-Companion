import { overCapNote } from "./overCapNote.js";
import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import {
  PSTRANSCRIPT_SOURCE,
  parsePsTranscript,
  type PsTranscriptParseResult,
} from "../psTranscriptImport.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, noteParsed, abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";

function transcriptNote(
  parsed: PsTranscriptParseResult,
  rawCount: number,
  debug?: ImportDebugRecorder,
): string {
  return (
    `PowerShell transcript import (${parsed.format}): ${parsed.events.length} event(s) from ` +
    `${parsed.transcripts} transcript(s), ${parsed.total} ${parsed.format === "log-analytics" ? "row(s)" : "file"}` +
    describeFloor(rawCount, parsed.events.length) +
    (parsed.skipped ? `, ${parsed.skipped} row(s) skipped (not a transcript line)` : "") +
    overCapNote(parsed, debug) +
    (parsed.outputOmitted
      ? `, ${parsed.outputOmitted} distinct output line(s) over the per-transcript limit not kept`
      : "") +
    (parsed.localClock ? "; transcript times are the host's local clock, read as UTC" : "") +
    `, ${parsed.iocs.length} IOC(s)`
  );
}

/**
 * PowerShell transcripts (#3694): a Log Analytics `PSTranscript_CL` export or a transcript `.txt`.
 * Deterministic (no AI call): one event per typed command and one per PowerShell launch, graded by
 * the 4104 script-block tables; the shared merge → tagger → demote order then applies, so an Info
 * command ends up in the super-timeline only.
 */
export async function importPsTranscript(
  ctx: ImportContext,
  caseId: string,
  text: string,
  opts: {
    label: string;
    idPrefix: string; // unique per import so ids never collide
    importedAt: string;
    minSeverity?: Severity; // gate-aware import floor — see applySeverityFloor
    onProgress?: (done: number, total: number) => void;
    debug?: ImportDebugRecorder;
    signal?: AbortSignal; // the import job's Cancel — checked right before the merge
  },
): Promise<InvestigationState> {
  const parsedRaw = parsePsTranscript(text, opts.label, { debug: opts.debug });
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "PowerShell transcript", parsed.total);

  const delta = deltaSchema.parse({
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [PSTRANSCRIPT_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: transcriptNote(parsed, parsedRaw.events.length, opts.debug),
    summary: "",
  });

  return ctx.withStateLock(caseId, async () => {
    abortIfCancelled(opts.signal);
    const saved = await mergeAndSaveDelta(ctx, caseId, delta, {
      windowSequence: -1,
      timestamp: opts.importedAt,
      sourceScreenshots: [opts.label],
    });
    opts.onProgress?.(1, 1);
    return saved;
  });
}
