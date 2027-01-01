import { logActivity, type ActivityCategory } from "../analysis/activityLog.js";
import type { RouteContext } from "./context.js";

/**
 * Something the next synthesis reads was changed by hand: say who and what in the activity log, and
 * mark the conclusions out of date (#1599), as every other such change does. A notebook entry counts
 * only while the case sends its notebook to the model.
 */
export async function recordAnalystInput(
  ctx: RouteContext,
  caseId: string,
  category: ActivityCategory,
  action: string,
  detail: string,
): Promise<void> {
  void logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
    category,
    action,
    detail,
  });
  if (action.startsWith("notebook-") && !(await ctx.getControl(caseId)).includeNotebook) return;
  await ctx.markConclusionsOutOfDate(caseId, detail);
}
