/// <reference types="vite/client" />
// GUARDRAIL: a function over evidence text, or over a list of events, costs in step with its input.
//
// Text is judged by time, on 4,000 and 16,000 characters with a wide margin; event lists by counting
// the fields read, on 200 and 800 events. A function that fails is listed in scaling-open.json with a
// reason, and an entry that passes must be taken out. A function whose arguments cannot be built from
// their types is listed there too, so a new one has to be looked at.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { within } from "./regexProbe.js";
import { call, countedEvents, LIST_SHAPES, targets, TEXT_SHAPES, textOf, type Target } from "./scaleProbe.js";

const open = JSON.parse(readFileSync(new URL("./scaling-open.json", import.meta.url), "utf8")) as {
  grows: Record<string, string>;
  unmade: Record<string, string>;
  /** Called with made-up arguments they throw or read nothing, so their growth is not judged. */
  notRun: string[];
  /** OPEN: their time sits at the line, so that only their field reads are judged. */
  untimed: Record<string, string>;
};
const modules = import.meta.glob<Record<string, unknown>>("../../src/**/*.ts");
type Fn = (...a: unknown[]) => unknown;
const load = async (t: Target): Promise<Fn> => (await modules[`../../src/${t.module}`]())[t.name] as Fn;

const SHORT = 4_000;
const SLOW_MS = 60;
const CUT_MS = 3_000;
/** A slow linear function runs several times here, on a busy runner. */
const LIST_CUT_MS = 30_000;
/** Fields read on 4x the events: 4 times for a pass, 16 times for a pass inside a pass. */
const READS_LIMIT = 8;

const time = (run: () => unknown): number => {
  const start = process.hrtime.bigint();
  run();
  return Number(process.hrtime.bigint() - start) / 1e6;
};
const best = (run: () => unknown, runs: number): number =>
  Math.min(...Array.from({ length: runs }, () => time(run)));

/** A run that throws did what it did before throwing; an argument it refuses is not a growth. */
const tried = (run: () => unknown) => () => {
  try {
    const result = run();
    if (result instanceof Promise) result.catch(() => {});
  } catch {
    // refused input
  }
};

/**
 * 4x the input costs 4x when linear and 16x when quadratic. A listed entry (no floor) is still slow
 * from 8x, so that it does not drop off by itself.
 */
const ratioOver = (floorMs: number): number => (floorMs ? 11 : 8);

/** An unlisted function fails only when a second measurement says the same: a pause does not repeat. */
const twice = (floorMs: number, on: () => string | null): string | null => {
  const first = on();
  return first && floorMs ? on() : first;
};

/** Growth on 4x the text, by ratio alone when `floorMs` is 0, so a listed entry is not judged by speed. */
function slowText(fn: Fn, t: Target, floorMs: number): string | null {
  const of = (shape: string, length: number) => {
    const text = textOf(shape, length);
    return tried(() => call(fn, t, t.subject === "text" ? text : text.split(/(?<=.{8})/s)));
  };
  for (const shape of TEXT_SHAPES) {
    let slow = false;
    const done = within(CUT_MS, () => {
      if (time(of(shape, SHORT)) < SLOW_MS / 16) return;
      const short = best(of(shape, SHORT), 3);
      const long = best(of(shape, SHORT * 4), 2);
      slow = long > floorMs && long > short * ratioOver(floorMs);
    });
    if (slow || !done) return JSON.stringify(shape);
  }
  return null;
}

/** Fields read, and then time, which also sees a search through a list the function made of them. */
function slowList(fn: Fn, t: Target, floorMs: number, byTime: boolean): string | null {
  for (const shape of LIST_SHAPES) {
    const reads = (n: number): number => {
      const { list, count } = countedEvents(n, shape);
      tried(() => call(fn, t, list))();
      return count.reads;
    };
    const timed = (n: number): number => {
      const { list } = countedEvents(n, shape);
      const plain = list.map((e) => ({ ...e }));
      return time(tried(() => call(fn, t, plain)));
    };
    let slow = false;
    const done = within(LIST_CUT_MS, () => {
      const short = reads(200);
      slow = short > 0 && reads(800) > short * READS_LIMIT;
      if (slow || !byTime) return;
      const small = Math.min(timed(1_000), timed(1_000));
      if (small < floorMs / 16) return;
      const large = timed(4_000);
      // 4x the events: sorting and a bounded window stay well under this, a pass in a pass is 16x.
      slow = large > floorMs && large > small * ratioOver(floorMs);
    });
    if (slow || !done) return shape;
  }
  return null;
}

/**
 * False when the made-up arguments do not get the function to work: it throws, or it reads fewer
 * fields than there are events. Such a run shows nothing about its growth.
 */
function runs(fn: Fn, t: Target): boolean {
  try {
    if (t.subject !== "events") {
      const text = "logon by alice from 203.0.113.5 to ZULU-VICTOR-DC07";
      call(fn, t, t.subject === "text" ? text : [text]);
      return true;
    }
    const { list, count } = countedEvents(50, "distinct");
    call(fn, t, list);
    return count.reads >= 50;
  } catch {
    return false;
  }
}

const { made, unmade } = targets();

describe("functions over evidence text and event lists", () => {
  it(
    "cost in step with their input",
    async () => {
      const grows: Record<string, string> = {};
      const notRun: string[] = [];
      for (const t of made) {
        const fn = await load(t);
        if (!runs(fn, t)) {
          notRun.push(t.key);
          continue;
        }
        const floor = open.grows[t.key] ? 0 : SLOW_MS;
        const on = twice(floor, () =>
          t.subject === "events" ? slowList(fn, t, floor, !open.untimed[t.key]) : slowText(fn, t, floor),
        );
        if (on) grows[t.key] = on;
      }
      expect(notRun.sort()).toEqual([...open.notRun].sort());
      const built = new Set(made.map((t) => t.key));
      expect(Object.keys(open.untimed).filter((k) => !built.has(k))).toEqual([]);
      const unlisted = Object.entries(grows).filter(([k]) => !open.grows[k]);
      expect(unlisted.map(([k, on]) => `${k} on ${on}`)).toEqual([]);
      expect(Object.keys(open.grows).filter((k) => !grows[k])).toEqual([]);
      expect(made.length).toBeGreaterThan(150);
    },
    timeBudget(120_000),
  );

  // A new function this cannot call is not silently out: give its type a builder, or list it.
  it("names every function it cannot call", () => {
    expect(unmade.map((u) => u.key).sort()).toEqual(Object.keys(open.unmade).sort());
  });
});
