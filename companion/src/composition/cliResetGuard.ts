/**
 * Signal guard for `reanalyze --reset` (#3146).
 *
 * `--reset` saves an empty state before the first window runs. The state from before the reset
 * lives only in memory, so a Ctrl-C (or a SIGTERM / SIGHUP from a terminal or service manager)
 * part-way through used to leave the case emptied or half rebuilt on disk.
 *
 * While armed, the first stop signal:
 *   1. marks the run as aborting, so no new window or synthesis starts;
 *   2. waits for the work already in flight to settle, so its own state save cannot land after
 *      the restore;
 *   3. puts the prior state back and exits with the conventional signal code.
 * Further signals during the restore are ignored, so a second Ctrl-C cannot interrupt the very
 * save that protects the case. SIGKILL and power loss cannot be caught by any handler.
 *
 * Coexists with the provider child registry (providers/processTree.ts): that listener is prepended,
 * kills the provider process trees and does not re-raise while this listener is present.
 */

const SIGNAL_EXIT_CODES: Readonly<Record<string, number>> = { SIGHUP: 129, SIGINT: 130, SIGTERM: 143 };

/** The slice of `process` the guard uses — injectable so tests never signal the vitest worker. */
export interface ResetGuardProcess {
  on(event: NodeJS.Signals, listener: () => void): unknown;
  removeListener(event: NodeJS.Signals, listener: () => void): unknown;
}

export interface ResetGuardDeps {
  /** Saves the state from before --reset. */
  restore: () => Promise<void>;
  log: (msg: string) => void;
  /** Defaults to `process`. */
  proc?: ResetGuardProcess;
  /** Defaults to `process.exit`. */
  exit?: (code: number) => void;
  platform?: NodeJS.Platform;
}

export interface ResetGuard {
  /** Runs work that may save state. Once aborting, the work is not started and never settles. */
  run<T>(work: () => Promise<T>): Promise<T>;
  /** True once a stop signal arrived. */
  readonly aborting: boolean;
  /** Disarms the guard: after a normal finish the new state is the intended one. */
  dispose(): void;
}

const errText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

export function installResetGuard(deps: ResetGuardDeps): ResetGuard {
  const proc: ResetGuardProcess = deps.proc ?? process;
  const exit = deps.exit ?? ((code: number) => process.exit(code));
  const platform = deps.platform ?? process.platform;
  const { log, restore } = deps;
  const signals: NodeJS.Signals[] =
    platform === "win32" ? ["SIGINT", "SIGTERM"] : ["SIGINT", "SIGTERM", "SIGHUP"];
  const inFlight = new Set<Promise<unknown>>();
  const listeners = new Map<NodeJS.Signals, () => void>();
  let aborting = false;

  const abort = async (sig: NodeJS.Signals): Promise<void> => {
    log(`\n${sig} received — waiting for the current step, then restoring the state from before --reset…`);
    await Promise.allSettled([...inFlight]);
    try {
      await restore();
      log("Interrupted — restored the state from before --reset.");
    } catch (e) {
      log(`Interrupted — could not restore the state from before --reset: ${errText(e)}`);
    }
    exit(SIGNAL_EXIT_CODES[sig] ?? 1);
  };

  for (const sig of signals) {
    const fn = () => {
      if (aborting) {
        log(`${sig} received again — still restoring the prior state, please wait.`);
        return;
      }
      aborting = true;
      void abort(sig);
    };
    listeners.set(sig, fn);
    proc.on(sig, fn);
  }

  return {
    run<T>(work: () => Promise<T>): Promise<T> {
      if (aborting) return new Promise<T>(() => {});
      const p = work();
      inFlight.add(p);
      const untrack = () => inFlight.delete(p);
      p.then(untrack, untrack);
      return p;
    },
    get aborting() {
      return aborting;
    },
    dispose() {
      for (const [sig, fn] of listeners) proc.removeListener(sig, fn);
      listeners.clear();
    },
  };
}
