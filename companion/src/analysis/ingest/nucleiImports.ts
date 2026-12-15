import { deltaSchema } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { NUCLEI_SOURCE, parseNuclei } from "../nucleiImport.js";
import { describeFloor } from "./floorNote.js";
import { noteEmptyImport, noteParsed, abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import type { ImportContext } from "./importContext.js";

/**
 * Nuclei scan results (#3637): defender-run exposure findings, one event per finding, deterministic
 * (no AI call). The merge → tagger → demote order is the shared one, so an Info finding ends up in
 * the super-timeline only, like any other Info row. Re-importing the same file is absorbed by the
 * merge's own duplicate check (same description, time and asset).
 */
export async function importNuclei(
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
  const parsedRaw = parseNuclei(text);
  const parsed = { ...parsedRaw, events: applySeverityFloor(parsedRaw.events, opts.minSeverity) };
  noteParsed(opts.debug, parsed.total, parsedRaw.events, parsed.events);
  const skippedNote =
    parsed.skipped > 0 ? `${parsed.skipped} record(s) skipped (not a usable Nuclei finding)` : "";
  if (parsed.events.length === 0 && parsed.iocs.length === 0)
    return noteEmptyImport(ctx, caseId, opts, "Nuclei", parsed.total, skippedNote || undefined);

  const delta = deltaSchema.parse({
    findings: [],
    iocs: parsed.iocs.map((c, i) => ({ id: `${opts.idPrefix}i${i + 1}`, type: c.type, value: c.value })),
    mitreTechniques: [],
    forensicEvents: parsed.events.map((e, i) => ({
      ...e,
      id: `${opts.idPrefix}e${i + 1}`,
      sources: e.sources?.length ? e.sources : [NUCLEI_SOURCE],
    })),
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `Nuclei import (${parsed.format}): ${parsed.events.length} exposure finding(s) from ${parsed.total} record(s)` +
      describeFloor(parsedRaw.events.length, parsed.events.length) +
      (skippedNote ? `, ${skippedNote}` : "") +
      `, ${parsed.iocs.length} scanned asset IOC(s)`,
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
