// One import attempt's hold on the sign-ins it stores (#4063, caseSqliteWorkerSignIns.ts). An attempt
// that fails or is cancelled before its merge leaves no case rows, so it must not keep holding them: a
// later Undo of the retry would otherwise leave them in use.

import { getServerLogger } from "../../logging/serverLogger.js";
import { signInBatch } from "../authObservationStore.js";
import type { ImportContext } from "./importContext.js";

/** Releases the attempt's hold unless its rows reached the case. Never throws. */
export async function releaseIfNotLanded(
  ctx: ImportContext,
  caseId: string,
  label: string,
  batch: string,
): Promise<void> {
  try {
    // The merge writes the import's timeline entry with its rows (#3803): an entry means they are in.
    const { timeline } = await ctx.opts.stateStore.loadOverviewWithoutIocs(caseId);
    if (timeline.some((t) => t.sourceScreenshots?.includes(label))) return;
    await ctx.opts.authObservationStore?.release(caseId, batch);
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: sign-ins of the failed import ${label} were not released — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
  }
}

/** Wraps a whole-file importer that stores sign-ins: it gets this attempt's ownership batch. */
export function withSignInAttempt<O extends { idPrefix: string; label: string }, R>(
  run: (ctx: ImportContext, caseId: string, text: string, opts: O, signIns: string) => Promise<R>,
): (ctx: ImportContext, caseId: string, text: string, opts: O) => Promise<R> {
  return async (ctx, caseId, text, opts) => {
    const batch = signInBatch(opts.idPrefix);
    try {
      return await run(ctx, caseId, text, opts, batch);
    } catch (error) {
      await releaseIfNotLanded(ctx, caseId, opts.label, batch);
      throw error;
    }
  };
}
