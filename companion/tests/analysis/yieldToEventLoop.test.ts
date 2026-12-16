import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createItemSliceClock,
  createSliceClock,
  forEachGroupYielding,
  forEachYielding,
} from "../../src/analysis/yieldToEventLoop.js";

// #3671: reading the clock costs about 1 µs on an hpet/acpi_pm host, so a sliced loop over 210k
// cheap items spent ~220 ms on clock reads alone. Per-item loops use a clock that reads the timer
// every few calls; the exact clock (cockpit phase boundaries) still reads it on every call.

/** Fake `performance.now`: each read advances the clock by `stepMs` (or by `steps[i]`). */
function fakeClock(step: number | ((read: number) => number)): { reads: () => number } {
  let now = 0;
  let reads = 0;
  vi.spyOn(performance, "now").mockImplementation(() => {
    const value = now;
    now += typeof step === "number" ? step : step(reads);
    reads++;
    return value;
  });
  return { reads: () => reads };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("createItemSliceClock", () => {
  it("budget 0 is due on every call", () => {
    const clock = createItemSliceClock(0);
    for (let i = 0; i < 1000; i++) expect(clock.due()).toBe(true);
  });

  it("reads the clock only every few calls when the calls are cheap", () => {
    const clock0 = fakeClock(0.001);
    const clock = createItemSliceClock(25);
    const afterCreate = clock0.reads();
    clock.due();
    expect(clock0.reads()).toBe(afterCreate + 1); // the first call always reads the clock
    for (let i = 1; i < 10_000; i++) clock.due();
    const reads = clock0.reads() - afterCreate;
    expect(reads).toBeGreaterThan(0);
    expect(reads).toBeLessThanOrEqual(10_000 / 16);
  });

  it("reads the clock on every heavy call and is due once the budget has passed", () => {
    const clock0 = fakeClock(5);
    const clock = createItemSliceClock(25);
    const afterCreate = clock0.reads();
    const due: boolean[] = [];
    for (let i = 0; i < 10; i++) due.push(clock.due());
    expect(clock0.reads() - afterCreate).toBe(10);
    // creation reads 0; calls read 5, 10, 15, 20, 25 → due on the 5th, then again 25 ms later.
    expect(due).toEqual([false, false, false, false, true, false, false, false, false, true]);
  });
});

describe("createSliceClock (exact clock for phase boundaries)", () => {
  it("is due on the first call at or past the budget, even after near-instant calls", () => {
    // Creation and 3 near-instant calls, then calls 10 ms apart (heavy phases).
    fakeClock((read) => (read < 4 ? 0.001 : 10));
    const clock = createSliceClock(25);
    const due: boolean[] = [];
    for (let i = 0; i < 8; i++) due.push(clock.due());
    // reads: 0 (create), 0.001, 0.002, 0.003, then 0.004, 10.004, 20.004, 30.004, 40.004
    expect(due).toEqual([false, false, false, false, false, false, true, false]);
  });
});

describe("forEachYielding", () => {
  it("reads the clock far fewer times than there are cheap items", async () => {
    const clock0 = fakeClock(0.001);
    let calls = 0;
    await forEachYielding(
      Array.from({ length: 10_000 }, (_, i) => i),
      () => calls++,
      25,
    );
    expect(calls).toBe(10_000);
    expect(clock0.reads()).toBeLessThan(10_000 / 16);
  });
});

// Fairness: a clock that kept its slice start across a yield billed the time the loop sat
// suspended (other loops running) to its next slice, so a resumed loop was due again after a few
// items while a newly started loop ran full slices: the newest sliced read starved the older ones.
describe("slice clocks restart after a yield", () => {
  /** A settable fake `performance.now` that only moves when the test or an item moves it. */
  function settableClock(): { advance: (ms: number) => void } {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    return { advance: (ms) => (now += ms) };
  }

  it("createSliceClock.restart() starts a fresh slice, not billing the suspended time", () => {
    const t = settableClock();
    const clock = createSliceClock(25);
    t.advance(25);
    expect(clock.due()).toBe(true);
    t.advance(100); // suspended while other work ran
    clock.restart();
    t.advance(10);
    expect(clock.due()).toBe(false);
    t.advance(15);
    expect(clock.due()).toBe(true);
  });

  it("createItemSliceClock.restart() starts a fresh slice and does not shrink the stride", () => {
    const t = settableClock();
    const clock = createItemSliceClock(25);
    let calls = 0;
    const runUntilDue = (): number => {
      let n = 0;
      for (;;) {
        t.advance(1);
        n++;
        calls++;
        if (clock.due()) return n;
      }
    };
    const first = runUntilDue();
    t.advance(500); // suspended
    clock.restart();
    const second = runUntilDue();
    expect(calls).toBe(first + second);
    // A fresh slice runs about the full budget (1 ms items, 25 ms budget), not a stride of one item.
    expect(second).toBeGreaterThanOrEqual(25);
    expect(second).toBeLessThanOrEqual(25 + 4);
  });

  it("two sliced loops share the CPU in order: the one started first finishes first", async () => {
    const t = settableClock();
    const order: string[] = [];
    const runs: string[] = [];
    const loop = (name: string) =>
      forEachYielding(
        Array.from({ length: 300 }, (_, i) => i),
        () => {
          t.advance(1); // every item costs 1 ms of fake time
          if (runs[runs.length - 1] !== name) runs.push(name);
        },
        25,
      ).then(() => order.push(name));
    const a = loop("A");
    // Let A run a few slices alone, then start B.
    for (let i = 0; i < 3; i++) await new Promise<void>((r) => setImmediate(r));
    const b = loop("B");
    await Promise.all([a, b]);
    expect(order).toEqual(["A", "B"]);
    // Alternating slices: neither loop is reduced to a few items per turn.
    const switches = runs.length;
    expect(switches).toBeLessThan((600 / 12) * 2);
  });

  it("loops suspended together share one budget per turn; a lone loop keeps the whole budget", async () => {
    const t = settableClock();
    // Slices: the items each loop runs between two of its yields, in the order they ran.
    let slices: { name: string; items: number }[] = [];
    let open = new Map<string, { name: string; items: number }>();
    const loop = (name: string, length: number) =>
      forEachYielding(
        Array.from({ length }, (_, i) => i),
        () => {
          t.advance(1);
          let slice = open.get(name);
          if (!slice) {
            slice = { name, items: 0 };
            open.set(name, slice);
            slices.push(slice);
          }
          slice.items++;
        },
        24,
      );
    const realSetImmediate = globalThis.setImmediate;
    vi.spyOn(globalThis, "setImmediate").mockImplementation((cb) =>
      realSetImmediate(() => {
        open = new Map(); // a yield closes every loop's open slice
        cb();
      }),
    );

    await loop("solo", 100);
    // Alone: the whole budget (to within the clock's read stride of 3 items at this budget).
    expect(slices[0].items).toBeGreaterThanOrEqual(24);
    expect(slices[0].items).toBeLessThanOrEqual(27);
    slices = [];
    open = new Map();
    await Promise.all([loop("A", 240), loop("B", 240), loop("C", 240)]);
    // After the first slices, three loops share each turn: about 24 / 3 = 8 items each, so one turn
    // (a slice of A, B and C) is about one budget, not three.
    const middle = slices.slice(6, -6).map((r) => r.items);
    expect(middle.length).toBeGreaterThan(10);
    for (const items of middle) expect(items).toBeLessThanOrEqual(9);
  });
});

// Group items (an evidence-graph node's eventIds, a hash's hosts) cost up to a few hundred ms each.
// After a run of cheap items the strided clock reads the time only every 32 items, so 32 heavy items
// could run in one slice; the group loop reads the clock after every item.
describe("forEachGroupYielding", () => {
  async function heaviestSlice(
    loop: typeof forEachYielding,
  ): Promise<{ calls: number[]; heavyPerSlice: number }> {
    let now = 0;
    vi.spyOn(performance, "now").mockImplementation(() => now);
    const realSetImmediate = globalThis.setImmediate;
    let heavyInSlice = 0;
    let heavyPerSlice = 0;
    vi.spyOn(globalThis, "setImmediate").mockImplementation((cb) =>
      realSetImmediate(() => {
        heavyInSlice = 0;
        cb();
      }),
    );
    const calls: number[] = [];
    await loop(
      Array.from({ length: 300 }, (_, i) => i),
      (i) => {
        calls.push(i);
        const heavy = i >= 200;
        now += heavy ? 20 : 0.001;
        if (heavy) heavyPerSlice = Math.max(heavyPerSlice, ++heavyInSlice);
      },
      25,
    );
    vi.restoreAllMocks();
    return { calls, heavyPerSlice };
  }

  it("reads the clock after every item, so a run of heavy items never passes a slice", async () => {
    const group = await heaviestSlice(forEachGroupYielding);
    expect(group.calls).toEqual(Array.from({ length: 300 }, (_, i) => i));
    expect(group.heavyPerSlice).toBeLessThanOrEqual(2); // 20 ms items, 25 ms budget
    const strided = await heaviestSlice(forEachYielding);
    expect(strided.heavyPerSlice).toBeGreaterThan(2); // what the group loop avoids
  });
});
