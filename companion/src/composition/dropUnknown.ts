/**
 * A dropped text file detection could not place (#3731): an Azure configuration snapshot is set aside
 * in `_skipped/` with a SKIPPED drop-log line that names it — the product decision is never to import
 * one — and anything else fails with the same named reason the /import routes give (#1302, #1308).
 */
import { azureConfigSnapshotSkipReason } from "../analysis/azureConfigSnapshot.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import { unknownImportHintFor } from "../analysis/importKindHints.js";
import { emitImportDebug } from "../routes/importDebugEmit.js";
import type { DropOutcome } from "./dropBatch.js";

export function unknownDropOutcome(
  caseId: string,
  name: string,
  text: string,
  debug: ImportDebugRecorder,
): DropOutcome {
  const skipped = azureConfigSnapshotSkipReason(text);
  if (skipped) return { ok: false, skipped };
  emitImportDebug(caseId, debug, "failed"); // the refusal's detection decision (#1736)
  return {
    ok: false,
    reason: unknownImportHintFor(name, text) ?? "unrecognized file type (not a supported import format)",
  };
}
