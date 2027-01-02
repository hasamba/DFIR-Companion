import { logActivity, type ActivityCategory } from "../analysis/activityLog.js";
import {
  assetEditsText,
  renderHypothesisBlocks,
  renderNotebookBlock,
} from "../analysis/ai/synthesisInputs.js";
import type { RouteContext } from "./context.js";

/**
 * What the next synthesis reads of the analyst's notebook, hypotheses and asset edits.
 * The lines are sorted: an edit moves an entry up the list, which is no news to the conclusions.
 * A notebook entry counts only while the case sends its notebook to the model.
 */
export async function analystPromptText(ctx: RouteContext, caseId: string): Promise<string> {
  const { assetOverridesStore, hypothesisStore, notebookStore } = ctx.options;
  const assets = assetOverridesStore ? assetEditsText(await assetOverridesStore.load(caseId)) : "";
  const hypotheses = renderHypothesisBlocks(hypothesisStore ? await hypothesisStore.load(caseId) : []);
  const withNotebook = notebookStore && (await ctx.getControl(caseId)).includeNotebook;
  const notebook = withNotebook ? renderNotebookBlock(await notebookStore.load(caseId)) : "";
  const blocks = [notebook, hypotheses.analyst, hypotheses.refuted, assets];
  return blocks.map((block) => block.split("\n").sort().join("\n")).join("\n");
}

/**
 * Something the analyst entered by hand changed: say who and what in the activity log, and mark the
 * conclusions out of date (#1599) when the next synthesis would read something else. `before` is
 * analystPromptText from before the write; without it the change is one synthesis always reads.
 */
export async function recordAnalystInput(
  ctx: RouteContext,
  caseId: string,
  category: ActivityCategory,
  action: string,
  detail: string,
  before?: string,
): Promise<void> {
  void logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
    category,
    action,
    detail,
  });
  if (before !== undefined && before === (await analystPromptText(ctx, caseId))) return;
  await ctx.markConclusionsOutOfDate(caseId, detail);
}
