/**
 * Hand the event loop one macrotask turn, so a long CPU-bound job lets queued requests (`/health`,
 * other cases, manual writes) and timers run between its phases (#2058).
 *
 * `setImmediate` runs after pending I/O callbacks, unlike `await Promise.resolve()`, which resolves as
 * a microtask and lets nothing else in. It changes no data and adds no supersede check: a caller that
 * must stop when cancelled checks its own signal around the await.
 */
export function yieldToEventLoop(): Promise<void> {
  return new Promise<void>((resolve) => setImmediate(resolve));
}

/**
 * A turn that lets timers and newly arrived requests run even when the caller resumed from I/O
 * (#3964). Called from an I/O callback, `setImmediate` fires in the same loop iteration's check
 * phase, before any timer or new connection is serviced; the second one fires an iteration later.
 */
export async function yieldFullTurn(): Promise<void> {
  await yieldToEventLoop();
  await yieldToEventLoop();
}

/** How long one slice of a sliced loop may run before it hands the event loop a turn (#2716). */
export const SLICE_BUDGET_MS = 25;

/**
 * A slice clock: `due()` says the current slice has used its budget; `restart(sharing)` starts a
 * fresh slice of `budget / sharing`. Sliced loops resume with `yieldSlice`, which restarts the clock
 * after the turn: the time a loop sat suspended while other loops ran is not billed to its next slice
 * (else a resumed loop was due again after a few items while a newly started one ran full slices, and
 * the newest sliced read starved the older ones), and the loops suspended together share one budget
 * per turn (else every turn ran a full slice of each of them back to back).
 */
export interface SliceClock {
  due(): boolean;
  restart(sharing?: number): void;
}

/** Sliced loops suspended in `yieldSlice` right now: the loops that resume in the same turn. */
let suspendedSlices = 0;

/**
 * The yield of a sliced loop whose clock is due: one event-loop turn, then a fresh slice that shares
 * the budget with the other sliced loops that were suspended alongside it. A loop that runs alone
 * gets the whole budget, as before.
 */
export async function yieldSlice(clock: SliceClock): Promise<void> {
  suspendedSlices++;
  await yieldToEventLoop();
  const sharing = suspendedSlices; // this loop and those still waiting to resume
  suspendedSlices--;
  clock.restart(sharing);
}

/** Yield to the event loop when `clock` is due (yieldSlice); a phase-boundary turn for a sliced derive. */
export async function yieldIfDue(clock: SliceClock): Promise<void> {
  if (clock.due()) await yieldSlice(clock);
}

/**
 * A slice clock for a long loop (#2716): `due()` says the current slice has used its budget and
 * starts the next one. The loop awaits `yieldSlice()` only when it is due, so a short run never
 * yields and a long one yields about every `budgetMs`.
 */
export function createSliceClock(budgetMs = SLICE_BUDGET_MS): SliceClock {
  let start = performance.now();
  let slice = budgetMs;
  return {
    due() {
      const now = performance.now();
      if (now - start < slice) return false;
      start = now;
      return true;
    },
    restart(sharing = 1) {
      slice = budgetMs / Math.max(1, sharing);
      start = performance.now();
    },
  };
}

/** The most calls `createItemSliceClock` lets pass between two clock reads (#3671). */
const MAX_CHECK_STRIDE = 32;

/**
 * A slice clock for a loop over many cheap items (#3671). A clock read costs about 1 µs on some
 * hosts (hpet/acpi_pm), as much as a cheap item, so this clock reads the timer only every few calls:
 * enough calls that cheap items skip most reads, few enough that the calls between two reads take
 * about an eighth of the budget. Heavy items and budget 0 read it on every call. Phase-boundary
 * callers, whose calls follow heavy work of varying cost, keep the exact `createSliceClock`.
 */
export function createItemSliceClock(budgetMs = SLICE_BUDGET_MS): SliceClock {
  let start = performance.now();
  let lastRead = start;
  let slice = budgetMs;
  let stride = 1; // the first call always reads the clock
  let pending = 0;
  return {
    due() {
      if (++pending < stride) return false;
      const now = performance.now();
      stride = nextStride(slice, (now - lastRead) / pending);
      lastRead = now;
      pending = 0;
      if (now - start < slice) return false;
      start = now;
      return true;
    },
    restart(sharing = 1) {
      const now = performance.now();
      slice = budgetMs / Math.max(1, sharing);
      start = now;
      lastRead = now; // the suspended time is not a cost per call
      pending = 0;
    },
  };
}

/** Calls between clock reads: about an eighth of the budget at the measured cost per call. */
function nextStride(budgetMs: number, msPerCall: number): number {
  if (!(budgetMs > 0)) return 1;
  if (!(msPerCall > 0)) return MAX_CHECK_STRIDE;
  return Math.max(1, Math.min(MAX_CHECK_STRIDE, Math.floor(budgetMs / 8 / msPerCall)));
}

/** `items.map(fn)` in slices that yield to the event loop: the same values, in the same order. */
export async function mapYielding<T, R>(
  items: readonly T[],
  fn: (item: T, index: number) => R,
  budgetMs = SLICE_BUDGET_MS,
): Promise<R[]> {
  const clock = createItemSliceClock(budgetMs);
  const out: R[] = new Array<R>(items.length);
  for (let i = 0; i < items.length; i++) {
    out[i] = fn(items[i], i);
    if (clock.due()) await yieldSlice(clock);
  }
  return out;
}

/** `items.forEach(fn)` in slices that yield to the event loop: the same calls, in the same order (#3664). */
export async function forEachYielding<T>(
  items: readonly T[],
  fn: (item: T, index: number) => void,
  budgetMs = SLICE_BUDGET_MS,
): Promise<void> {
  const clock = createItemSliceClock(budgetMs);
  for (let i = 0; i < items.length; i++) {
    fn(items[i], i);
    if (clock.due()) await yieldSlice(clock);
  }
}

/**
 * forEachYielding for items that are groups of events (a node's eventIds, a hash's hosts), each up to
 * a few hundred ms: the exact clock reads the time after every item, so a run of heavy items cannot
 * pass a strided read. Same calls, in the same order.
 */
export async function forEachGroupYielding<T>(
  items: readonly T[],
  fn: (item: T, index: number) => void,
  budgetMs = SLICE_BUDGET_MS,
): Promise<void> {
  const clock = createSliceClock(budgetMs);
  for (let i = 0; i < items.length; i++) {
    fn(items[i], i);
    if (clock.due()) await yieldSlice(clock);
  }
}
