import { toCaseRelative, type CustodyExportSkip } from "../analysis/custody.js";
import type { RouteContext } from "./context.js";

/**
 * The server-log line for an artifact a case export could not attest to (#3180): it gets no
 * `exported` custody entry, so the log says which one and why. `missing` is the documented skip (the
 * file was deleted, so nothing about it left) and logs at info; `refused` and `unreadable` mean
 * evidence that is still under custody went unrecorded, and log as a warning.
 */
export function logExportSkip(
  ctx: Pick<RouteContext, "store" | "serverLogger">,
  caseId: string,
): (skip: CustodyExportSkip) => void {
  return (skip) => {
    const path = toCaseRelative(ctx.store.caseDir(caseId), skip.artifactPath) ?? skip.artifactPath;
    const why = skip.detail ? `${skip.reason}: ${skip.detail}` : skip.reason;
    const line = `[export] case=${caseId}: ${path} not recorded as exported — ${why}`;
    if (skip.reason === "missing") ctx.serverLogger.info(line, { caseId });
    else ctx.serverLogger.warn(line, { caseId });
  };
}
