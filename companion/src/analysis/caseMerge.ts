import { createHash } from "node:crypto";
import type { AnalysisDelta } from "./responseSchema.js";
import type { InvestigationState } from "./stateTypes.js";
import type { StateStore } from "./stateStore.js";
import type { SavedFull } from "./stateStoreShip.js";
import type { WindowContext } from "./stateMerge.js";
import { correlationGroups } from "./correlate.js";
import { getAppVersion } from "../version.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { MERGE_INDEX_VERSION, MergeCommitUnknown, mergeIncrementally } from "./incrementalMerge.js";
import { readBack, readBackPayload } from "./incrementalMergeRows.js";
import { fixedPointsYielding } from "./mergeYielding.js";
import { mapYielding, yieldToEventLoop } from "./yieldToEventLoop.js";
import { mergeIndexEntry } from "./mergeIndex.js";
import { settleFailedWrite, type MergeCommitHooks } from "./mergeCommitCheck.js";

/**
 * Merge an importer's delta into a case and save it (#1874) — the incremental merge when it can show
 * the result is today's, today's full load → merge → save otherwise. Call it inside the case's state
 * lock, as every importer already does.
 *
 * `complete` says whether `state` is the whole case. The incremental merge returns the case metadata,
 * the IOCs it touched and the forensic rows it wrote, not every row: it never read the others.
 */
export interface CaseMergeResult {
  state: InvestigationState;
  complete: boolean;
}

/** The stamp a case's merge index must carry to be trusted: this merge's version and this build's. */
export function mergeIndexStamp(): string {
  return `${MERGE_INDEX_VERSION}:${getAppVersion()}`;
}

/**
 * The stamp for this merge: the build's, plus a digest of the analyst's "different hosts" bare names
 * when there are any (#3248). Undoing a dismissal lets stored rows that were kept apart correlate,
 * so an index recorded under another set is stale: the stamp check sends the next merge down the
 * full path, which re-indexes under the new stamp. No dismissals → the plain stamp, index kept.
 */
export function mergeStampFor(distinctBareHosts: ReadonlySet<string> | undefined): string {
  const stamp = mergeIndexStamp();
  if (!distinctBareHosts?.size) return stamp;
  const digest = createHash("sha256")
    .update([...distinctBareHosts].sort().join("\n"))
    .digest("hex");
  return `${stamp}|dh:${digest.slice(0, 16)}`;
}

function supportsIncremental(store: StateStore): boolean {
  return typeof (store as Partial<StateStore>).mergeSnapshot === "function";
}

// The merge's full save (#3676): with each row's payload text when the store returns it.
function saveFullForMerge(store: StateStore, merged: InvestigationState): Promise<SavedFull> {
  if (typeof (store as Partial<StateStore>).saveFullForMerge === "function") {
    return store.saveFullForMerge(merged, true);
  }
  return store.saveFull(merged, true).then((generation) => ({ generation }));
}

export async function mergeIntoCase(
  store: StateStore,
  caseId: string,
  delta: AnalysisDelta,
  ctx: WindowContext,
  fullMerge: (state: InvestigationState) => InvestigationState | Promise<InvestigationState>,
  hooks?: MergeCommitHooks,
): Promise<CaseMergeResult> {
  const log = getServerLogger();
  const stamp = mergeStampFor(ctx.distinctBareHosts);
  const incremental = supportsIncremental(store);
  if (incremental) {
    let result: Awaited<ReturnType<typeof mergeIncrementally>> | undefined;
    try {
      result = await mergeIncrementally(store, caseId, delta, ctx, stamp);
    } catch (err) {
      // An apply whose outcome is unknown (it may have committed) is never followed by a second
      // merge of the same delta: the import fails, as a failed save always made it — unless the
      // caller asked for the case to be checked and it shows the write landed (#3583).
      if (err instanceof MergeCommitUnknown) {
        if (!err.state) throw err.cause;
        await settleFailedWrite(store, caseId, err.state, delta, ctx, hooks, err.cause);
        return { state: err.state, complete: false };
      }
      // Anything else was thrown before the apply, by a step that only reads: nothing was written.
      const reason = err instanceof Error ? err.message : String(err);
      log.warn(`[merge] incremental merge stopped (${reason}); taking the full-state merge`, { caseId });
    }
    if (result?.ok) {
      hooks?.onSaved(result.state);
      log.debug(`[merge] incremental: read ${result.read} row(s), placed ${result.written}`, { caseId });
      return { state: result.state, complete: false };
    }
    if (result) log.info(`[merge] full-state merge: ${result.reason}`, { caseId });
  }
  const merged = await fullMerge(await store.load(caseId));
  if (!incremental) {
    try {
      await store.save(merged);
    } catch (err) {
      await settleFailedWrite(store, caseId, merged, delta, ctx, hooks, err);
      return { state: merged, complete: true };
    }
    hooks?.onSaved(merged);
    return { state: merged, complete: true };
  }
  // Saved with the index marked unsettled: until indexAfterFullSave says otherwise, the next merge
  // is a full one too.
  let saved: SavedFull;
  try {
    saved = await saveFullForMerge(store, merged);
  } catch (err) {
    // Committed after all: the index stays unsettled, so the next merge is a full one.
    await settleFailedWrite(store, caseId, merged, delta, ctx, hooks, err);
    return { state: merged, complete: true };
  }
  hooks?.onSaved(merged);
  try {
    await indexAfterFullSave(store, caseId, merged, saved, stamp, ctx);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    log.warn(`[merge] could not index the case after a full merge (${reason})`, { caseId });
  }
  return { state: merged, complete: true };
}

/**
 * Tell the dashboards about a merge (#1874). An incremental merge returns part of the case, so they
 * are told the case changed and load it themselves (only when one is watching) instead of being
 * handed the part.
 */
export async function announceCaseMerge(
  opts: {
    stateStore: Pick<StateStore, "load">;
    onState?: (state: InvestigationState) => void;
    onStateChanged?: (caseId: string) => void;
  },
  caseId: string,
  out: CaseMergeResult,
): Promise<void> {
  if (out.complete) opts.onState?.(out.state);
  else if (opts.onStateChanged) opts.onStateChanged(caseId);
  else if (opts.onState) opts.onState(await opts.stateStore.load(caseId));
}

/**
 * Index the rows a full save wrote (every row, the first time and after an upgrade), and record whether the stored
 * timeline would fold again on the next merge. A full save stores the timeline in array order, so a
 * row's position names its event.
 */
async function indexAfterFullSave(
  store: StateStore,
  caseId: string,
  merged: InvestigationState,
  saved: SavedFull,
  stamp: string,
  ctx: Pick<WindowContext, "timestamp" | "distinctBareHosts">,
): Promise<void> {
  const at = ctx.timestamp;
  const stale = await store.mergeStalePositions(caseId, stamp);
  const rows = merged.forensicTimeline;
  // The entries come from `merged`: only while nothing was written since the save do the stored rows
  // read as `merged` does. Otherwise the index stays as it was (the next merge re-reads those rows).
  if (!stale || stale.generation !== saved.generation || stale.rowCount !== rows.length) return;
  // In slices (#2716): on a large case each step below held the event loop for seconds. The index
  // write still names the save's generation, and the worker refuses it if anything committed since.
  // #3676: read back from the payload text the save made of each row — the same JSON readBack makes.
  // Each text is let go as it is read, so the case is not held twice through the rest of this pass.
  const payloads = saved.payloads?.length === rows.length ? saved.payloads : undefined;
  const values = payloads
    ? await mapYielding(payloads, (p, i) => {
        payloads[i] = "";
        return readBackPayload(p);
      })
    : await mapYielding(rows, (e) => readBack(e));
  const staleValues = stale.positions.map((p) => values[p]);
  const clean = await fixedPointsYielding(staleValues, at, ctx.distinctBareHosts);
  await yieldToEventLoop();
  const opts = { distinctBareHosts: ctx.distinctBareHosts }; // the same refusals as the merge (#3248)
  const stable = !correlationGroups(values, opts).some((group) => group.length > 1);
  await yieldToEventLoop();
  const entries = await mapYielding(stale.positions, (position, i) => ({
    position,
    index: { ...mergeIndexEntry(staleValues[i]), clean: clean[i] },
  }));
  await store.mergeIndexWrite(caseId, saved.generation, entries, { stamp, stable });
}
