// One import attempt's hold on the sign-ins it stores (#4063, caseSqliteWorkerSignIns.ts). An attempt
// that fails or is cancelled before its merge leaves no case rows, so it must not keep holding them: a
// later Undo of the retry would otherwise leave them in use.

import { currentMergeSession } from "../mergeSession.js";
import { getServerLogger } from "../../logging/serverLogger.js";
import { signInBatch, type AuthObservationStore } from "../authObservationStore.js";
import type { ImportContext } from "./importContext.js";

/** What releasing needs of a case: an import's context, or the start-up pass's routes. */
export interface SignInCase {
  opts: {
    authObservationStore?: AuthObservationStore;
    stateStore: Pick<ImportContext["opts"]["stateStore"], "loadOverviewWithoutIocs">;
  };
}

/** Releases the attempt's hold unless its rows reached the case. Never throws. */
export async function releaseIfNotLanded(
  ctx: SignInCase,
  caseId: string,
  label: string,
  batch: string,
): Promise<void> {
  const store = ctx.opts.authObservationStore;
  if (!store) return;
  try {
    // The merge writes the import's timeline entry with its rows (#3803): an entry means they are in.
    const { timeline } = await ctx.opts.stateStore.loadOverviewWithoutIocs(caseId);
    if (!timeline.some((t) => t.sourceScreenshots?.includes(label))) await store.release(caseId, batch);
    await store.settle(caseId, batch);
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: sign-ins of the failed import ${label} were not released — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
  }
}

/**
 * Confirms or releases every attempt not yet confirmed: at start-up (a process stopped before the
 * merge), and after a drop batch's held merges (their save may have failed). No import of the case
 * may be running.
 */
export async function releaseInterruptedSignIns(ctx: SignInCase, caseId: string): Promise<void> {
  const pending = (await ctx.opts.authObservationStore?.pending(caseId)) ?? [];
  for (const { batch, label } of pending) await releaseIfNotLanded(ctx, caseId, label, batch);
}

/** Wraps a whole-file importer that stores sign-ins: it gets this attempt's ownership batch. */
export function withSignInAttempt<O extends { idPrefix: string; label: string }, R>(
  run: (ctx: ImportContext, caseId: string, text: string, opts: O, signIns: string) => Promise<R>,
): (ctx: ImportContext, caseId: string, text: string, opts: O) => Promise<R> {
  return async (ctx, caseId, text, opts) => {
    const batch = signInBatch(opts.idPrefix);
    try {
      const result = await run(ctx, caseId, text, opts, batch);
      // Under a drop batch's merge hold (#3676) the merge is not saved yet: the batch checks it later.
      if (!currentMergeSession(caseId)) await ctx.opts.authObservationStore?.settle(caseId, batch);
      return result;
    } catch (error) {
      await releaseIfNotLanded(ctx, caseId, opts.label, batch);
      throw error;
    }
  };
}
