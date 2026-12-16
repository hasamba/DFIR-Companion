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

/** How long one slice of a sliced loop may run before it hands the event loop a turn (#2716). */
export const SLICE_BUDGET_MS = 25;

/**
 * A slice clock for a long loop (#2716): `due()` says the current slice has used its budget and
 * starts the next one. The loop awaits `yieldToEventLoop()` only when it is due, so a short run never
 * yields and a long one yields about every `budgetMs`.
 */
export function createSliceClock(budgetMs = SLICE_BUDGET_MS): { due(): boolean } {
  let start = performance.now();
  return {
    due() {
      const now = performance.now();
      if (now - start < budgetMs) return false;
      start = now;
      return true;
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
export function createItemSliceClock(budgetMs = SLICE_BUDGET_MS): { due(): boolean } {
  let start = performance.now();
  let lastRead = start;
  let stride = 1; // the first call always reads the clock
  let pending = 0;
  return {
    due() {
      if (++pending < stride) return false;
      const now = performance.now();
      stride = nextStride(budgetMs, (now - lastRead) / pending);
      lastRead = now;
      pending = 0;
      if (now - start < budgetMs) return false;
      start = now;
      return true;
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
    if (clock.due()) await yieldToEventLoop();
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
    if (clock.due()) await yieldToEventLoop();
  }
}
