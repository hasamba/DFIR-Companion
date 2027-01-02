import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import { countsFromSettled, notifyImport } from "../analysis/importNotification.js";
import { aiExtractionFromDebug, cutAtLimitFromDebug } from "../analysis/importMeta.js";
import type { ImportBaseline } from "../analysis/importBaseline.js";
import type { RouteContext } from "./context.js";
import { logImportCounts } from "./importActivity.js";
import { isAiDependent } from "./importKinds.js";
import type { SettledImport } from "./importSettle.js";

/**
 * What a replayed import records once it has settled, as a live import does: the activity entry, the
 * import record and an Undo step when it changed the case. Best-effort: the rows are already in.
 */
export async function recordReplayedImport(
  ctx: RouteContext,
  replay: {
    caseId: string;
    kind: string;
    storedName: string;
    linesIn: number;
    baseline: ImportBaseline;
    settled: SettledImport;
    debug?: ImportDebugRecorder;
  },
): Promise<void> {
  const { options } = ctx;
  const { caseId, kind, storedName, baseline, settled, debug } = replay;
  const { timelineDiff: tDiff, iocsDiff: iDiff } = settled;
  const label = `${kind} (${storedName})`;
  const path = isAiDependent(kind) ? "ai" : "deterministic";
  const cutAtLimit = cutAtLimitFromDebug(debug);
  logImportCounts(options, caseId, label, {
    events: tDiff.added.length,
    iocs: iDiff.added.length,
    cutAtLimit,
  });
  const counts = { ...countsFromSettled(settled), ...(cutAtLimit ? { cutAtLimit } : {}) };
  notifyImport(ctx.dispatchNotify, { caseId, source: storedName, ok: true, counts });
  try {
    if (options.importMetaStore) {
      await options.importMetaStore.record(caseId, {
        kind,
        file: storedName,
        diff: tDiff,
        superTimelineAddedCount: settled.superTimelineAddedCount,
        superTimelineAvailable: settled.superTimelineAvailable,
        superTimelineEvicted: settled.superTimelineEvicted,
        iocsDiff: iDiff,
        linesIn: replay.linesIn,
        path,
        truncation: options.pipeline?.consumeImportTruncation?.(caseId, storedName) ?? null,
        aiExtraction: aiExtractionFromDebug(path, debug),
        cutAtLimit,
      });
      options.onImportMeta?.(caseId);
    }
    const changed = [tDiff.added, tDiff.removed, iDiff.added, iDiff.removed].some((rows) => rows.length);
    if (changed || settled.principalNamesChanged) await ctx.pushImportCheckpoint(caseId, baseline, label);
  } catch (err) {
    ctx.serverLogger.warn(
      `[import] ${caseId}: the replay of ${storedName} was not recorded — ${String(err)}`,
    );
  }
}
