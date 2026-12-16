import type { InvestigationState } from "./stateTypes.js";
import type { StateStore } from "./stateStore.js";
import { flushMergeSession } from "./caseMerge.js";
import { MergeSession, runInMergeSession } from "./mergeSession.js";
import { getServerLogger } from "../logging/serverLogger.js";

/**
 * One HOLD of a merge session (#3676, analysis/mergeSession.ts): the case's state lock is taken
 * once, `body` runs its importers on a call chain that sees the session, and the held merges are
 * saved, indexed and announced once before the lock is let go.
 *
 * Every other writer of the case waits for the hold, so the caller bounds it (the drop batch ends a
 * hold after a time budget and starts the next one). Inside the hold the importers' own state-lock
 * calls go through the session's mutex instead of the lock the hold already owns.
 *
 * A body that throws is not flushed: its merges are dropped with it (the drop batch never throws
 * out of a hold; a throw means its files were never reported and stay in drop/ for the next sweep).
 * A flush whose save did not land throws MergeFlushError naming the merges it held.
 */
export interface MergeHoldDeps {
  stateStore: StateStore;
  /** The case's real state lock. */
  withStateLock: <T>(caseId: string, fn: () => Promise<T>) => Promise<T>;
  /** Tell the dashboards about the saved state. */
  announce: (caseId: string, state: InvestigationState) => Promise<void>;
}

export interface MergeHoldOutcome<T> {
  value: T;
  /** Whole-case loads and held merges the hold made, and whether its flush saved anything. */
  loads: number;
  held: number;
  saved: boolean;
  /** How long the save, index pass and notice took (ms). */
  flushMs: number;
}

export function runMergeHold<T>(
  deps: MergeHoldDeps,
  caseId: string,
  body: (session: MergeSession) => Promise<T>,
): Promise<MergeHoldOutcome<T>> {
  return deps.withStateLock(caseId, async () => {
    const session = new MergeSession(caseId);
    let value: T;
    try {
      value = await runInMergeSession(session, () => body(session));
    } catch (err) {
      session.discard();
      throw err;
    } finally {
      session.active = false;
    }
    const flushStart = Date.now();
    const saved = await flushMergeSession(deps.stateStore, session);
    if (saved)
      await deps
        .announce(caseId, saved)
        .catch((err: unknown) =>
          getServerLogger().warn(
            `[merge] ${caseId}: saved; the dashboards' notice failed — ${(err as Error)?.message ?? String(err)}`,
            { caseId },
          ),
        );
    const flushMs = Date.now() - flushStart;
    return { value, loads: session.loads, held: session.held, saved: !!saved, flushMs };
  });
}
