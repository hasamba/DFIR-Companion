import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createItemSliceClock,
  createSliceClock,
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
