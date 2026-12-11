import type { AnalysisDelta } from "./responseSchema.js";
import type { InvestigationState } from "./stateTypes.js";
import type { StateStore } from "./stateStore.js";
import type { WindowContext } from "./stateMerge.js";
import { getServerLogger } from "../logging/serverLogger.js";

/**
 * What a caller that treats "saved" as its commit point passes to a merge (#3583). Without it a
 * merge behaves as it always did: any throw is a failed merge.
 *
 * With it, the merge says when its write has committed — before the dashboards are told, so a notice
 * that throws afterwards is a failure after the save, not of it — and a write that throws is checked
 * against the case before it counts as failed (a store worker can commit and then lose its reply).
 */
export interface MergeCommitHooks {
  /** The write committed, or the case shows it did. `state` is what the merge stored. */
  onSaved(state: InvestigationState): void;
  /** The write threw and the case could not be read to tell whether it committed. Called before the throw. */
  onUnknown(state: InvestigationState, checkError: unknown): void;
}

type OverviewReader = Pick<StateStore, "loadOverviewWithoutIocs">;

// The note entry mergeDelta appends for this delta: one per merge, in the same write as the IOCs and
// the rest of the case body, so a stored copy is the write's receipt. Earlier copies (an import retried
// with the same timestamp) are on both sides of the count, so only this write's copy tips it.
function noteCount(
  timeline: InvestigationState["timeline"],
  delta: Pick<AnalysisDelta, "timelineNote">,
  ctx: WindowContext,
) {
  return timeline.filter(
    (t) =>
      t.description === delta.timelineNote &&
      t.timestamp === ctx.timestamp &&
      t.windowSequence === ctx.windowSequence,
  ).length;
}

async function storedNoteCount(
  store: OverviewReader,
  caseId: string,
  delta: Pick<AnalysisDelta, "timelineNote">,
  ctx: WindowContext,
): Promise<number> {
  if (!delta.timelineNote.trim()) throw new Error("the merge wrote no note to check the case against");
  return noteCount((await store.loadOverviewWithoutIocs(caseId)).timeline, delta, ctx);
}

/**
 * A merge write threw. Without hooks, rethrow it (every merge's behaviour before #3583). With hooks:
 * the case holds the write's note → it committed, `onSaved` is told and this returns normally; no note
 * → rethrow, nothing was written; the case cannot be read → `onUnknown`, then rethrow.
 */
export async function settleFailedWrite(
  store: OverviewReader,
  caseId: string,
  merged: InvestigationState,
  delta: Pick<AnalysisDelta, "timelineNote">,
  ctx: WindowContext,
  hooks: MergeCommitHooks | undefined,
  err: unknown,
): Promise<void> {
  if (!hooks) throw err;
  const log = getServerLogger();
  const reason = err instanceof Error ? err.message : String(err);
  let stored: number;
  try {
    stored = await storedNoteCount(store, caseId, delta, ctx);
  } catch (checkError) {
    const why = checkError instanceof Error ? checkError.message : String(checkError);
    log.warn(`[merge] the write failed (${reason}) and its outcome could not be checked (${why})`, {
      caseId,
    });
    hooks.onUnknown(merged, checkError);
    throw err;
  }
  if (stored < noteCount(merged.timeline, delta, ctx)) throw err;
  log.warn(`[merge] the write reported an error (${reason}) but the case holds it: it committed`, { caseId });
  hooks.onSaved(merged);
}

/**
 * Run a merge whose caller passed no hooks of its own with "saved" as its commit point (#3587), as
 * the batched import's final merge already is (#3583). A throw after the write committed — the
 * dashboards' notice, the reload behind it — is logged and the saved state returned, so the import
 * reports success and is not imported a second time. A write that did not commit, or whose outcome
 * could not be checked, still throws.
 */
export async function withSaveAsCommitPoint(
  caseId: string,
  label: string,
  run: (hooks: MergeCommitHooks) => Promise<InvestigationState>,
): Promise<InvestigationState> {
  let saved: InvestigationState | undefined;
  let unknown = false;
  const hooks: MergeCommitHooks = {
    onSaved: (state) => {
      saved = state;
    },
    onUnknown: () => {
      unknown = true;
    },
  };
  try {
    return await run(hooks);
  } catch (err) {
    if (unknown || !saved) throw err;
    const reason = err instanceof Error ? err.message : String(err);
    getServerLogger().warn(
      `[import] ${caseId} ${label}: saved; its notice failed: ${reason} — the import is kept`,
      {
        caseId,
      },
    );
    return saved;
  }
}
