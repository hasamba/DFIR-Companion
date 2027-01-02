import { loadDistinctBareHosts } from "../analysis/hostDuplicateDismissals.js";
import type { ClockSkewRecord } from "../analysis/clockSkewStore.js";
import { warnLine } from "../logging/serverLogger.js";
import type { RouteContext } from "./context.js";

/** What the case-state view aligns clocks with, and why it does not when it cannot. */
export interface CaseStateAlignment {
  skew: ClockSkewRecord | undefined;
  scope: { hosts?: readonly string[]; distinctBareHosts?: ReadonlySet<string> };
  notice?: string;
}

/**
 * Alignment needs the analyst's "different hosts" decisions. When they cannot be read, aligning could
 * move two hosts' events onto one clock, so the view keeps the recorded times and says so. The case
 * still opens.
 */
export async function alignmentFor(
  options: RouteContext["options"],
  caseId: string,
  skew: ClockSkewRecord | undefined,
): Promise<CaseStateAlignment> {
  if (!skew?.alignEnabled || !options.stateStore) return { skew, scope: {} };
  // A page is part of the case: hosts are keyed over the whole case's spellings (#3247).
  const hosts = await options.stateStore.forensicHosts(caseId);
  try {
    const distinctBareHosts = await loadDistinctBareHosts(options.hostDuplicateDismissalStore, caseId);
    return { skew, scope: { hosts, distinctBareHosts } };
  } catch (err) {
    warnLine(`[clock-skew] ${caseId}: alignment off: ${(err as Error).message}`);
    const code = (err as NodeJS.ErrnoException).code ?? "read failed";
    return {
      skew: undefined,
      scope: {},
      notice: `Clock alignment is off: the list of hosts marked as different could not be read (${code}). Times are shown as recorded.`,
    };
  }
}
