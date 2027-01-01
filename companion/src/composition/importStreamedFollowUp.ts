import { getServerLogger } from "../logging/serverLogger.js";
import { recordImportRun, type ImportRunContext, type ImportRunRecord } from "../routes/importRunRecorder.js";
import type { AppOptions } from "../routes/appOptions.js";
import type { StreamedDoorway } from "../routes/context.js";
import { logImportCounts } from "../routes/importActivity.js";
import type { StreamedSettled } from "./importIngestSettle.js";

/**
 * What a streamed import records after its settle, on behalf of the doorway that called it. The
 * Import button records these itself (routes/importFromHandle.ts); a doorway that goes through
 * ingestStreamed gets them here. A monitor, MCP, SO-CRATES and the rule re-scan name no doorway
 * and record nothing more. The drop folder writes its own activity entry
 * (composition/dropImportNotify.ts).
 */
export interface StreamedFollowUp {
  options: AppOptions;
  doorway: StreamedDoorway | undefined;
  caseId: string;
  kind: string;
  storedName: string;
  settled: StreamedSettled;
}

export function followUpStreamedImport(f: StreamedFollowUp): void {
  const { options, doorway, caseId, settled } = f;
  if (!doorway || !settled.counts) return; // no counts: the settle did not run, so nothing is known
  if (doorway === "drop") return;
  logImportCounts(options, caseId, `${f.kind} (${f.storedName})`, {
    events: settled.addedEvents,
    iocs: settled.addedIocs,
    cutAtLimit: settled.counts.cutAtLimit,
  });
}

/**
 * The import's analysis-run record, so a pushed, tool-run or dropped import can be replayed and
 * compared like an uploaded one. Written inside the caller's import section, against its baseline.
 * Best-effort: the rows are already in the case.
 */
export async function recordStreamedRun(runCtx: ImportRunContext, run: ImportRunRecord): Promise<void> {
  try {
    await recordImportRun(runCtx, run);
  } catch (err) {
    getServerLogger().warn(`[import] ${run.caseId}: no run record for ${run.storedName} — ${String(err)}`);
  }
}
