import { logActivity } from "../analysis/activityLog.js";
import type { RouteContext } from "./context.js";
import {
  evidenceSafetyActivity,
  evidenceSafetyLines,
  type EvidenceSafetyFinding,
  type EvidenceSafetyFormat,
} from "../reports/evidenceSafety.js";

// The one line every human-readable export route writes when it ships with evidence-safety
// findings (#1006). Nothing when the export was clean; best-effort, like every activity append.
// Await it before answering: a line written after the answer lands on a case nobody expects to change.
export function logEvidenceSafety(
  options: Pick<RouteContext["options"], "activityLogStore" | "onActivity">,
  caseId: string,
  format: EvidenceSafetyFormat,
  found: readonly EvidenceSafetyFinding[] | readonly string[],
): Promise<void> {
  if (found.length === 0) return Promise.resolve();
  const lines =
    typeof found[0] === "string"
      ? (found as readonly string[])
      : evidenceSafetyLines(found as EvidenceSafetyFinding[]);
  return logActivity(
    options.activityLogStore,
    options.onActivity,
    caseId,
    evidenceSafetyActivity(format, lines),
  );
}
