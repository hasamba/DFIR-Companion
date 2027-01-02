/// <reference types="vite/client" />
// GUARDRAIL: a function over evidence text, or over a list of events, costs in step with its input.
//
// Text is judged by CPU time on 4,000 and 16,000 characters; event lists by counting the fields read
// on 200 and 800 events, and by CPU time on 1,000 and 4,000 (growth.ts holds the bars). A function
// that fails is listed in scaling-open.json with a reason, and an entry is taken out once it is
// clearly fast. A function whose arguments cannot be built from
// their types is listed there too, so a new one has to be looked at.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { BIG_MS, clearlyFast, clearlyGrows, cost, within } from "./growth.js";
import { call, countedEvents, LIST_SHAPES, targets, TEXT_SHAPES, textOf, type Target } from "./scaleProbe.js";

const open = JSON.parse(readFileSync(new URL("./scaling-open.json", import.meta.url), "utf8")) as {
  grows: Record<string, string>;
  unmade: Record<string, string>;
  /** Called with made-up arguments they throw or read nothing, so their growth is not judged. */
  notRun: string[];
};
const modules = import.meta.glob<Record<string, unknown>>("../../src/**/*.ts");
type Fn = (...a: unknown[]) => unknown;
const load = async (t: Target): Promise<Fn> => (await modules[`../../src/${t.module}`]())[t.name] as Fn;

const SHORT = 4_000;
/** A run that costs less than this on the short size cannot reach the bar on 4x it. */
const SCREEN_MS = BIG_MS / 32;
const LIST_CUT_MS = 30_000;
/** Fields read on 4x the events: 4 times for a pass, 16 times for a pass inside a pass. */
const READS_LIMIT = 8;

/** A run that throws did what it did before throwing; an argument it refuses is not a growth. */
const tried = (run: () => unknown) => () => {
  try {
    const result = run();
    if (result instanceof Promise) result.catch(() => {});
  } catch {
    // refused input
  }
};

/** The two runs of one shape of text. */
const textRuns = (fn: Fn, t: Target, shape: string) =>
  [SHORT, SHORT * 4].map((length) => {
    const text = textOf(shape, length);
    return tried(() => call(fn, t, t.subject === "text" ? text : text.split(/(?<=.{8})/s)));
  }) as [() => void, () => void];

const listRuns = (fn: Fn, t: Target, shape: (typeof LIST_SHAPES)[number]) =>
  [1_000, 4_000].map((n) => {
    const plain = countedEvents(n, shape).list.map((e) => ({ ...e }));
    return tried(() => call(fn, t, plain));
  }) as [() => void, () => void];

/** Fields read on 4x the events grow faster than the events do. A count, the same on every runner. */
function readsGrow(fn: Fn, t: Target, shape: (typeof LIST_SHAPES)[number]): boolean {
  const reads = (n: number): number => {
    const { list, count } = countedEvents(n, shape);
    tried(() => call(fn, t, list))();
    return count.reads;
  };
  let grows = false;
  const done = within(LIST_CUT_MS, () => {
    const short = reads(200);
    grows = short > 0 && reads(800) > short * READS_LIMIT;
  });
  return grows || !done;
}

/** The first shape a function that is not listed is clearly superlinear on, or null. */
function slowOn(fn: Fn, t: Target): string | null {
  if (t.subject !== "events")
    return (
      TEXT_SHAPES.find((shape) => {
        const [short, long] = textRuns(fn, t, shape);
        return cost(short) >= SCREEN_MS && clearlyGrows(short, long);
      }) ?? null
    );
  // Fields read first, and then time, which also sees a search through a list the function made of them.
  return (
    LIST_SHAPES.find((shape) => readsGrow(fn, t, shape) || clearlyGrows(...listRuns(fn, t, shape))) ?? null
  );
}

/** A listed function is done with only when every shape is clearly fast. */
const fastNow = (fn: Fn, t: Target): boolean =>
  t.subject === "events"
    ? LIST_SHAPES.every((shape) => !readsGrow(fn, t, shape) && clearlyFast(...listRuns(fn, t, shape)))
    : TEXT_SHAPES.every((shape) => clearlyFast(...textRuns(fn, t, shape)));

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
      const unlisted: string[] = [];
      const stale: string[] = [];
      const notRun: string[] = [];
      for (const t of made) {
        const fn = await load(t);
        if (!runs(fn, t)) notRun.push(t.key);
        else if (open.grows[t.key]) {
          if (fastNow(fn, t)) stale.push(t.key);
        } else {
          const on = slowOn(fn, t);
          if (on) unlisted.push(`${t.key} on ${JSON.stringify(on)}`);
        }
      }
      expect(notRun.sort()).toEqual([...open.notRun].sort());
      expect(unlisted).toEqual([]);
      expect(stale).toEqual([]);
      const built = new Set(made.map((t) => t.key));
      expect(Object.keys(open.grows).filter((k) => !built.has(k))).toEqual([]);
      expect(made.length).toBeGreaterThan(150);
    },
    timeBudget(120_000),
  );

  // A new function this cannot call is not silently out: give its type a builder, or list it.
  it("names every function it cannot call", () => {
    expect(unmade.map((u) => u.key).sort()).toEqual(Object.keys(open.unmade).sort());
  });
});
