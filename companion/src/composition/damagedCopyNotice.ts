import { relative, sep } from "node:path";
import { logActivity, type ActivityLogStore } from "../analysis/activityLog.js";
import { onSynthMetaNotSaved } from "../analysis/synthMeta.js";
import { logLine } from "../logging/serverLogger.js";
import { onDamagedCopy } from "../storage/lenientRows.js";

/**
 * Tell the analyst that a damaged state file was kept aside: a line in the server log, and an entry
 * in the case's activity log when the file belongs to a case. Without it the file just reads as
 * empty on the dashboard and nothing says why.
 */
export function announceDamagedCopies(casesRoot: string, activityLog: ActivityLogStore): void {
  onSynthMetaNotSaved(casesRoot, (caseId, detail) => {
    void logActivity(activityLog, undefined, caseId, {
      category: "ai",
      action: "synthesis-history-not-saved",
      detail,
      outcome: "error",
    });
  });
  onDamagedCopy(casesRoot, (path, copy) => {
    // Every copy is logged, also a server-wide file beside the cases folder.
    logLine(`[state] ${path} could not be read whole; it is kept as ${copy}`);
    const parts = relative(casesRoot, copy).split(sep);
    const [caseId, folder, ...name] = parts;
    if (caseId === ".." || folder !== "state") return;
    const file = name.join("/").replace(/\.corrupt-.*$/, "");
    void logActivity(activityLog, undefined, caseId, {
      category: "settings",
      action: "state-file-damaged",
      detail: `state/${file} was damaged and could not be read whole. The damaged copy is kept as state/${name.join("/")}.`,
      outcome: "error",
    });
  });
}
