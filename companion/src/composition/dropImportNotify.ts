import { logActivity, type ActivityLogStore } from "../analysis/activityLog.js";
import { cutAtLimitClause, notifyImport, type ImportCounts } from "../analysis/importNotification.js";
import type { NotificationEvent } from "../analysis/notifications.js";
import { logLine } from "../logging/serverLogger.js";
import { isDropImage, sweepCounts, type DropSweepDeps, type SweepTally } from "./dropBatch.js";
import type { DropResumed } from "./dropRetryCopy.js";

// A drop-folder sweep's "import finished" message (#2978). It replaces the failure-only milestone the
// sweep used to send, and moves it under the channel's imports toggle.
//
// ONLY COMPLETED EVIDENCE IMPORTS COUNT. A dropped image is a screenshot capture (left out, as
// extension screenshots are); an HTTP tool's file was only submitted, its verdict comes later; a
// pending or deferred file runs again on a later sweep. None of those finished an import, so a sweep
// that holds only them sends nothing.
//
// EVENT COUNTS ARE THE SUM OF EVERY FINISHED FILE'S SETTLE (#2982): each file's, or a batch's once.
// One finished evidence file that returned no counts (a recovered settle, an old hunt-zip progress
// line) makes the total unknown, so the message says the counts are not available rather than
// stating a silently low sum.

const SOURCE = "drop folder";

export function notifyDropSweep(
  dispatch: ((event: NotificationEvent) => void) | undefined,
  caseId: string,
  tally: Pick<SweepTally, "imported" | "failed" | "counts"> & Partial<Pick<SweepTally, "submitted">>,
): void {
  // The sweep lists a submitted file as imported for the dashboard's drop banner; here it is not (#3004).
  const submitted = new Set((tally.submitted ?? []).map((s) => s.relpath));
  const evidence = tally.imported.filter((relpath) => !isDropImage(relpath) && !submitted.has(relpath));
  const counts = sweepCounts(tally.counts);
  const failed = tally.failed.map((f) => ({ name: f.relpath, reason: f.reason }));
  if (!evidence.length && !failed.length) return;
  const ok = evidence.length > 0;
  notifyImport(
    dispatch,
    {
      caseId,
      source: `${SOURCE} (${evidence.length + failed.length} file${evidence.length + failed.length === 1 ? "" : "s"})`,
      ok,
      ...(ok && counts ? { counts } : {}),
      files: evidence.length + failed.length,
      ...(failed.length ? { failed } : {}),
      ...(ok ? {} : { reason: "no dropped file could be imported" }),
    },
    logLine,
  );
}

/** The sweep itself failed (listing, metadata or store I/O): nothing of it is known to have imported. */
export function notifyDropSweepFailed(
  dispatch: ((event: NotificationEvent) => void) | undefined,
  caseId: string,
  err: unknown,
): void {
  notifyImport(dispatch, { caseId, source: SOURCE, ok: false, reason: (err as Error).message }, logLine);
}

// The "import" activity entry of one finished drop import (#3368) — a file, a hunt zip, or a
// small-file batch once — the same entry an Import-button upload writes (routes/importActivity.ts).
// An unknown count is written as not available, never as a false zero (#2982). Fire-and-forget: a
// failed append never fails an import that already landed.

export interface DropActivitySink {
  activityLogStore?: ActivityLogStore;
  onActivity?: (caseId: string) => void;
}

function countsText(counts: ImportCounts | undefined): string {
  if (!counts) return "event and IOC counts are not available";
  const iocs = counts.iocsAdded === undefined ? "IOC count not available" : `+${counts.iocsAdded} IOC(s)`;
  return `+${counts.added} event(s), ${iocs}${cutAtLimitClause(counts.cutAtLimit)}`;
}

// A retry after a restart that reused the interrupted attempt's stored copy (#3884): the rows that
// attempt merged are credited, so the entry does not read as a bare "+0 event(s)".
function resumedText(resumed: DropResumed, counts: ImportCounts | undefined): string {
  return (
    `resumed after a restart; reused stored copy ${resumed.storedName}; ${resumed.priorEvents} event(s) ` +
    `from the interrupted attempt were already in the case, ${countsText(counts)} this run`
  );
}

export function logDropImportActivity(
  sink: DropActivitySink,
  caseId: string,
  label: string,
  counts: ImportCounts | undefined,
  resumed?: DropResumed,
): void {
  void logActivity(sink.activityLogStore, sink.onActivity, caseId, {
    category: "import",
    action: "import",
    detail: `${SOURCE} (${label}) — ${resumed ? resumedText(resumed, counts) : countsText(counts)}`,
  });
}

/** The sweep's per-import hook for one case, writing through the case's activity sink. */
export function dropActivityHook(
  caseId: string,
  sink: DropActivitySink,
): Pick<DropSweepDeps, "onSettledImport"> {
  return {
    onSettledImport: (label, counts, resumed) => logDropImportActivity(sink, caseId, label, counts, resumed),
  };
}
