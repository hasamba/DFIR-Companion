// How the checks that time something decide, so that a slow or busy runner cannot fail them.
//
// Time is the CPU time of this thread, so waiting for a core costs nothing. Two bars with a wide gap:
// a run on 4x the input is CLEARLY SUPERLINEAR only when it costs a lot and more than 10x, each size
// taken at its least of three; it is CLEARLY FAST only when every repeat is cheap or under 6x. A
// linear function is near 4x and a quadratic one near 16x. What lies between is neither: it does not
// fail a new member and does not make a listed one stale.
import { Script, createContext } from "node:vm";

const usage = (since?: NodeJS.CpuUsage): NodeJS.CpuUsage =>
  (process.threadCpuUsage ?? process.cpuUsage).call(process, since);

const context = createContext({});
const batch = new Script("run()");

/** Run `body`, cut off after `ms` on the wall. False when it was cut off. */
export function within(ms: number, body: () => void): boolean {
  context.run = body;
  try {
    batch.runInContext(context, { timeout: ms });
    return true;
  } catch (error) {
    if ((error as { code?: string }).code !== "ERR_SCRIPT_EXECUTION_TIMEOUT") throw error;
    return false;
  }
}

/** A hang guard only: a run that is cut off counts for the CPU time it had used by then. */
const CUT_MS = 5_000;

/** CPU milliseconds of one run. */
export function cost(run: () => unknown): number {
  const start = usage();
  within(CUT_MS, () => void run());
  const used = usage(start);
  return (used.user + used.system) / 1000;
}

const REPEATS = 3;
/** The long run of a new superlinear member costs at least this. */
export const BIG_MS = 100;
const GROWS = 10;
const FAST_MS = 20;
const FAST = 6;

export function clearlyGrows(short: () => unknown, long: () => unknown): boolean {
  let low = Infinity;
  let high = Infinity;
  for (let i = 0; i < REPEATS; i++) {
    high = Math.min(high, cost(long));
    if (high <= BIG_MS) return false;
    low = Math.min(low, cost(short));
  }
  return high > low * GROWS;
}

export function clearlyFast(short: () => unknown, long: () => unknown): boolean {
  for (let i = 0; i < REPEATS; i++) {
    const high = cost(long);
    if (high >= FAST_MS && high >= cost(short) * FAST) return false;
  }
  return true;
}
