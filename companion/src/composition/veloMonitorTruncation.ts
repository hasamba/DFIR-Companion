import { logActivity, type ActivityLogStore } from "../analysis/activityLog.js";
import type { VeloMonitor, VeloMonitorTruncation } from "../analysis/veloMonitorStore.js";
import { logLine } from "../logging/serverLogger.js";

// #3819: a live monitor poll whose narrowest window (one second) still held more rows than the row
// limit imported only the first part of it. Say so in the case's activity log, so the analyst learns
// which second was cut and how to keep every row, instead of the rows going missing in silence.
// #3821: the same for a second over the output BYTE limit, which is skipped whole.

export interface TruncationSink {
  activityLogStore?: ActivityLogStore;
  onActivity?: (caseId: string) => void;
}

const iso = (epoch: number) => new Date(epoch * 1000).toISOString();

/** The analyst-facing sentence for a cut window (also shown on the monitor row in the dashboard). */
export function truncationDetail(monitor: VeloMonitor, t: VeloMonitorTruncation): string {
  const who = monitor.allClients ? "all clients" : monitor.hostname || monitor.clientId;
  if (t.reason === "bytes")
    return (
      `Live monitor ${monitor.artifact} (${who}): ${iso(t.windowStart)} to ${iso(t.windowEnd)} was over ` +
      `the ${t.limit}-byte output limit, so it was skipped and none of its rows were imported. Raise ` +
      `DFIR_VELOCIRAPTOR_COLLECT_MAX_OUTPUT to keep them.`
    );
  return (
    `Live monitor ${monitor.artifact} (${who}): ${iso(t.windowStart)} to ${iso(t.windowEnd)} held more than ` +
    `the ${t.limit}-row limit, so only the first ${t.limit} rows were imported. Raise ` +
    `DFIR_VELOCIRAPTOR_MAX_ROWS to keep them all.`
  );
}

/** Write the cut to the server log and, fire-and-forget, to the case's activity log. */
export function logMonitorTruncation(
  sink: TruncationSink,
  caseId: string,
  monitor: VeloMonitor,
  t: VeloMonitorTruncation,
): void {
  const detail = truncationDetail(monitor, t);
  logLine(`[velo-monitor] case ${caseId}: ${detail}`);
  void logActivity(sink.activityLogStore, sink.onActivity, caseId, {
    actor: "velociraptor",
    category: "import",
    action: t.reason === "bytes" ? "velo-monitor-byte-limit" : "velo-monitor-row-limit",
    detail,
    targetType: "velo-monitor",
    targetId: monitor.id,
    outcome: "error",
  });
}
