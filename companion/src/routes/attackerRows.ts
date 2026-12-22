import type { AttackerSyncResult } from "../analysis/attackerAddressSync.js";
import type { RouteContext } from "./context.js";
import { runUnfrozenExclusive } from "./importCaseGuard.js";

/**
 * Bring the rows back in line with the `attacker` labels after a step that is not a label change but
 * rewrote stored rows: a manual tagger run, an Undo, a rolled-back Sigma re-grade (#4029). Best effort:
 * the step itself is done, so a failure is logged and the next import or label save finishes the work.
 */
export async function resyncAttackerRows(
  ctx: RouteContext,
  caseId: string,
): Promise<AttackerSyncResult | null> {
  try {
    return await ctx.syncAttackerRows(caseId, (id, fn) => runUnfrozenExclusive(ctx, id, fn));
  } catch (err) {
    ctx.serverLogger.warn(
      `[attacker-address] case=${caseId} rows not brought in line with the labels: ${(err as Error).message}`,
    );
    return null;
  }
}
