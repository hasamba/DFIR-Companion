import { logActivity, type ActivityLogStore } from "../analysis/activityLog.js";
import type { TimelineDiff } from "../analysis/timelineDiff.js";
import type { IocsDiff } from "../analysis/iocsDiff.js";
import { cutAtLimitClause } from "../analysis/importNotification.js";

/**
 * The 'import' activity-log entry an import writes once it has settled. Shared by POST /import and
 * POST /import-file: the path route was a copy of the text route without this call, so an import by
 * path left no audit-trail entry (#1906). Fire-and-forget like every activity line — a failed append
 * never fails an import that already landed.
 */
export function logImportActivity(
  sink: { activityLogStore?: ActivityLogStore; onActivity?: (caseId: string) => void },
  caseId: string,
  label: string,
  diffs: { timeline: TimelineDiff; iocs: IocsDiff },
  cutAtLimit?: number,
): void {
  const added = { events: diffs.timeline.added.length, iocs: diffs.iocs.added.length };
  logImportCounts(sink, caseId, label, { ...added, cutAtLimit });
}

/** The same entry for an import that holds its settled counts rather than its diffs. */
export function logImportCounts(
  sink: { activityLogStore?: ActivityLogStore; onActivity?: (caseId: string) => void },
  caseId: string,
  label: string,
  added: { events: number; iocs: number; cutAtLimit?: number },
): void {
  void logActivity(sink.activityLogStore, sink.onActivity, caseId, {
    category: "import",
    action: "import",
    detail:
      `${label} — +${added.events} event(s), +${added.iocs} IOC(s)` + cutAtLimitClause(added.cutAtLimit),
  });
}
