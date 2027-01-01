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
};
const modules = import.meta.glob<Record<string, unknown>>("../../src/**/*.ts");
type Fn = (...a: unknown[]) => unknown;
const load = async (t: Target): Promise<Fn> => (await modules[`../../src/${t.module}`]())[t.name] as Fn;

const SHORT = 4_000;
const SLOW_MS = 60;
const CUT_MS = 3_000;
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

/** The shape of text the function slows down on, or null. */
function slowText(fn: Fn, t: Target): string | null {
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
      slow = long > SLOW_MS && long > short * 8;
    });
    if (slow || !done) return JSON.stringify(shape);
  }
  return null;
}

function slowList(fn: Fn, t: Target): string | null {
  for (const shape of LIST_SHAPES) {
    const reads = (n: number): number => {
      const { list, count } = countedEvents(n, shape);
      tried(() => call(fn, t, list))();
      return count.reads;
    };
    let slow = false;
    const done = within(CUT_MS * 2, () => {
      const short = reads(200);
      slow = short > 0 && reads(800) > short * READS_LIMIT;
    });
    if (slow || !done) return shape;
  }
  return null;
}

const { made, unmade } = targets();

describe("functions over evidence text and event lists", () => {
  it(
    "cost in step with their input",
    async () => {
      const grows: Record<string, string> = {};
      for (const t of made) {
        const fn = await load(t);
        const on = t.subject === "events" ? slowList(fn, t) : slowText(fn, t);
        if (on) grows[t.key] = on;
      }
      const unlisted = Object.entries(grows).filter(([k]) => !open.grows[k]);
      expect(unlisted.map(([k, on]) => `${k} on ${on}`)).toEqual([]);
      expect(Object.keys(open.grows).filter((k) => !grows[k])).toEqual([]);
      expect(made.length).toBeGreaterThan(150);
    },
    timeBudget(90_000),
  );

  // A new function this cannot call is not silently out: give its type a builder, or list it.
  it("names every function it cannot call", () => {
    expect(unmade.map((u) => u.key).sort()).toEqual(Object.keys(open.unmade).sort());
  });
});
