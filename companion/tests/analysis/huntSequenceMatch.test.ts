import { describe, expect, it } from "vitest";
import { matchSequence, type SequenceRow } from "../../src/analysis/huntSequenceMatch.js";

const MIN = 60_000;

function row(id: string, at: number, steps: number[], extra: Partial<SequenceRow> = {}): SequenceRow {
  return {
    id,
    startMs: at * MIN,
    endMs: at * MIN,
    keys: ["alice"],
    stepBits: steps.reduce((bits, step) => bits | (1 << step), 0),
    gapBits: 0,
    yearInferred: false,
    ...extra,
  };
}

const blocker = (id: string, at: number, gap = 0): SequenceRow => row(id, at, [], { gapBits: 1 << gap });

function match(rows: readonly SequenceRow[], steps: number, within = 60, limit = 100) {
  return matchSequence(rows, { steps, withinMs: within * MIN, limit, checkRuntime: () => {}, tooManyOpen });
}

const tooManyOpen = (): never => {
  throw new Error("too many open chains");
};

const ids = (result: ReturnType<typeof match>): string[] =>
  result.chains.map((chain) => chain.steps.map((step) => step.id).join(">"));

describe("ordered hunt matching (#4387)", () => {
  it("finds the chain in time order whatever order the rows arrive in", () => {
    const rows = [row("c", 20, [2]), row("b", 5, [1]), row("a", 0, [0])];
    const found = match(rows, 3);
    expect(ids(found)).toEqual(["a>b>c"]);
    expect(found.chains[0].steps.map((step) => step.gapMs)).toEqual([undefined, 5 * MIN, 15 * MIN]);
    expect(found.chains[0].spanMs).toBe(20 * MIN);
    expect(ids(match([...rows].reverse(), 3))).toEqual(["a>b>c"]);
  });

  it("includes the window edge and excludes anything past it", () => {
    expect(ids(match([row("a", 0, [0]), row("b", 60, [1])], 2))).toEqual(["a>b"]);
    expect(ids(match([row("a", 0, [0]), row("b", 61, [1])], 2))).toEqual([]);
  });

  it("gives one chain per last row, with the closest earlier rows", () => {
    const rows = [
      row("a1", 0, [0]),
      row("a2", 2, [0]),
      row("b1", 3, [1]),
      row("b2", 4, [1]),
      row("c", 9, [2]),
    ];
    expect(ids(match(rows, 3))).toEqual(["a2>b2>c"]);
    const two = [row("a1", 0, [0]), row("a2", 2, [0]), row("b1", 3, [1]), row("b2", 4, [1])];
    expect(ids(match(two, 2))).toEqual(["a2>b1", "a2>b2"]);
  });

  it("still matches through a later step row when an excluded event kills the first", () => {
    const rows = [
      row("a", 0, [0]),
      row("b1", 1, [1]),
      blocker("x", 2, 1),
      row("b2", 3, [1]),
      row("c", 4, [2]),
    ];
    expect(ids(match(rows, 3))).toEqual(["a>b2>c"]);
    expect(ids(match([row("a", 0, [0]), blocker("x", 1), row("b", 2, [1])], 2))).toEqual([]);
  });

  it("keeps a chain whose excluded event sits exactly on a boundary and marks it", () => {
    for (const at of [0, 2]) {
      const found = match([row("a", 0, [0]), blocker("x", at), row("b", 2, [1])], 2);
      expect(ids(found)).toEqual(["a>b"]);
      expect(found.chains[0].flags).toContain("order unknown");
    }
  });

  it("allows equal times in either order and says the order is unknown", () => {
    const found = match([row("b", 1, [1]), row("a", 1, [0])], 2);
    expect(ids(found)).toEqual(["a>b"]);
    expect(found.chains[0].flags).toEqual(["order unknown"]);
  });

  it("never uses one row twice in a chain", () => {
    expect(ids(match([row("a", 0, [0, 1])], 2))).toEqual([]);
    const rows = [row("a", 0, [0, 1]), row("b", 0, [0, 1])];
    expect(ids(match(rows, 2)).sort()).toEqual(["a>b", "b>a"]);
  });

  it("finds a success inside a grouped row of failures and marks the gap", () => {
    const failures = row("f", 0, [0], { endMs: 240 * MIN });
    const found = match([failures, row("s", 120, [1])], 2);
    expect(ids(found)).toEqual(["f>s"]);
    expect(found.chains[0].spanMs).toBe(0);
    expect(found.chains[0].flags).toEqual(["row covers a time range; gap not exact"]);
  });

  it("uses a grouped row's last time for a later step", () => {
    const found = match([row("a", 100, [0]), row("b", 0, [1], { endMs: 110 * MIN })], 2);
    expect(ids(found)).toEqual(["a>b"]);
    expect(found.chains[0].steps[1]).toMatchObject({ atMs: 110 * MIN, gapMs: 10 * MIN });
  });

  it("keeps different keys apart and joins a row under each of its keys", () => {
    const rows = [
      row("a", 0, [0], { keys: ["alice", "bob"] }),
      row("b", 1, [1]),
      row("c", 2, [1], { keys: ["bob"] }),
      row("d", 3, [1], { keys: ["carol"] }),
    ];
    expect(match(rows, 2).chains.map((chain) => [chain.key, chain.steps[1].id])).toEqual([
      ["alice", "b"],
      ["bob", "c"],
    ]);
  });

  it("skips rows with no time or no key, and counts every chain past the limit", () => {
    const rows = [row("a", 0, [0]), row("u", 1, [1], { startMs: null }), row("k", 1, [1], { keys: [] })];
    expect(match(rows, 2).total).toBe(0);
    const many = match([row("a", 0, [0]), row("b", 1, [1]), row("c", 2, [1])], 2, 60, 1);
    expect([many.total, many.chains.length]).toEqual([2, 1]);
  });

  // Pair i starts later and ends its grouped second row earlier than pair i - 1, so none can stand in
  // for another; the first blocker stops a later first row from using an older pair's second row.
  const nestedPairs = (pairs: number): SequenceRow[] => [
    ...Array.from({ length: pairs }, (_, i) => [
      row(`a${i}`, 2 * i, [0]),
      row(`b${i}`, 2 * i + 1, [1], { endMs: (10 * pairs - i) * MIN }),
    ]).flat(),
    blocker("w", 5 * pairs, 0),
    blocker("x", 10 * pairs - 0.5, 1),
    row("c", 10 * pairs + 1, [2]),
  ];

  it("keeps an old open chain that only it can complete", () => {
    expect(ids(match(nestedPairs(25), 3, 10_000))).toEqual(["a0>b0>c"]);
  });

  it("stops instead of dropping an open chain when there are too many", () => {
    expect(() => match(nestedPairs(400), 3, 100_000)).toThrow("too many open chains");
  });

  it("still marks a long excluded row after many short ones", () => {
    const short = Array.from({ length: 12 }, (_, i) =>
      row(`x${i}`, 1 + i / 10, [], { gapBits: 1, endMs: (3 + i / 10) * MIN }),
    );
    const long = row("x", 0, [], { gapBits: 1, endMs: 50 * MIN });
    const found = match([long, ...short, row("a", 10, [0]), row("b", 20, [1])], 2);
    expect(found.chains[0].flags).toEqual(["a grouped excluded row covers this gap"]);
  });

  it("agrees with an exhaustive search on random small inputs", () => {
    for (let seed = 1; seed <= 3000; seed++) {
      const { rows, steps, within } = randomCase(seed);
      const found = new Map(
        match(rows, steps, within).chains.map((chain) => [chain.steps.at(-1)!.id, chain.spanMs / MIN]),
      );
      expect({ seed, found: [...found].sort() }).toEqual({
        seed,
        found: [...exhaustive(rows, steps, within)].sort(),
      });
    }
  });
});

function randomCase(seed: number): { rows: SequenceRow[]; steps: number; within: number } {
  let state = seed * 2_654_435_761;
  const next = (below: number): number => {
    state = (state * 48_271) % 2_147_483_647;
    return Math.abs(state) % below;
  };
  const steps = 2 + next(3);
  const rows = Array.from({ length: 3 + next(6) }, (_, index) => {
    const at = next(12);
    const bits = 1 + next((1 << steps) - 1);
    return row(`r${index}`, at, [], {
      endMs: (at + (next(4) === 0 ? 1 + next(6) : 0)) * MIN,
      stepBits: next(5) === 0 ? 0 : bits,
      gapBits: next(4) === 0 ? 1 + next((1 << (steps - 1)) - 1) : 0,
    });
  });
  return { rows, steps, within: 1 + next(10) };
}

/** Every assignment of distinct rows to steps: the last row's earliest instant, then its shortest span. */
function exhaustive(rows: readonly SequenceRow[], steps: number, within: number): Map<string, number> {
  const best = new Map<string, { at: number; span: number }>();
  const blocked = (gap: number, from: number, to: number, used: readonly string[]): boolean =>
    rows.some(
      (x) =>
        x.gapBits & (1 << gap) &&
        !used.includes(x.id) &&
        [x.startMs!, x.endMs].some((t) => t > from && t < to),
    );
  const walk = (chain: SequenceRow[], at: number, first: number | null): void => {
    const step = chain.length;
    const prev = chain.at(-1)!;
    if (step === steps) {
      const found = { at, span: (at - first!) / MIN };
      const old = best.get(prev.id);
      if (!old || found.at < old.at || (found.at === old.at && found.span < old.span))
        best.set(prev.id, found);
      return;
    }
    for (const next of rows) {
      if (!(next.stepBits & (1 << step)) || chain.includes(next)) continue;
      for (const arrive of new Set([next.startMs!, next.endMs])) {
        const depart = Math.min(prev.endMs, arrive);
        const start = first ?? depart;
        if (arrive < at || arrive - start > within * MIN) continue;
        if (blocked(step - 1, depart, arrive, [prev.id, next.id])) continue;
        walk([...chain, next], arrive, start);
      }
    }
  };
  for (const start of rows) if (start.stepBits & 1) walk([start], start.startMs!, null);
  return new Map([...best].map(([id, value]) => [id, value.span]));
}
