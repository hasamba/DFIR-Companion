// #3949: pairing a DELETE access with its handle rows must stay about linear in the rows on a handle,
// with exactly the result the original per-access rescan gave.
import { describe, expect, it } from "vitest";
import { pairedHandleRows, type HandleLifecycleRow } from "../../src/analysis/deletionHandleGrade.js";
import { DELETE_WINDOW_MS } from "../../src/analysis/sensitiveAccess.js";

/** The pre-#3949 implementation, kept verbatim as the reference the fast path must match. */
function referencePaired(
  accesses: ReadonlyMap<string, readonly number[]>,
  lifecycles: ReadonlyMap<string, readonly HandleLifecycleRow[]>,
): Set<string> {
  const out = new Set<string>();
  for (const [key, times] of accesses) {
    const rows = [...(lifecycles.get(key) ?? [])].sort((a, b) => a.at - b.at);
    for (const at of times) {
      const open = rows.filter((r) => r.kind === "open" && r.at <= at).pop();
      if (open?.info) out.add(open.id);
      const end = rows.find((r) => r.kind !== "delete" && r.at > at);
      const to = Math.min(at + DELETE_WINDOW_MS, end ? end.at : Infinity);
      for (const r of rows) if (r.kind === "delete" && r.info && r.at >= at && r.at <= to) out.add(r.id);
    }
  }
  return out;
}

/** A small deterministic PRNG so the mixed sample is the same on every run. */
function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

const KINDS: HandleLifecycleRow["kind"][] = ["open", "close", "delete"];

function mixedSample(seed: number) {
  const rnd = lcg(seed);
  const span = DELETE_WINDOW_MS * 4;
  // Coarse times so many rows and accesses share the same instant (same-second exports).
  const time = () => Math.floor(rnd() * 40) * Math.ceil(span / 40);
  const accesses = new Map<string, number[]>();
  const lifecycles = new Map<string, HandleLifecycleRow[]>();
  for (let k = 0; k < 6; k++) {
    const key = `host-${k}|4|0x3e7|0x1c`;
    accesses.set(key, Array.from({ length: Math.floor(rnd() * 12) }, time));
    const rows = Array.from({ length: Math.floor(rnd() * 30) }, (_, i) => ({
      id: `r${k}-${i}`,
      at: time(),
      kind: KINDS[Math.floor(rnd() * 3)],
      info: rnd() < 0.8,
    }));
    if (k !== 5) lifecycles.set(key, rows); // one key with accesses but no lifecycle rows
  }
  lifecycles.set("orphan|1|0x1|0x1", [{ id: "orphan", at: 0, kind: "delete", info: true }]);
  return { accesses, lifecycles };
}

describe("pairedHandleRows at scale (#3949)", () => {
  it("returns exactly what the per-access rescan returned on mixed samples", () => {
    for (let seed = 1; seed <= 300; seed++) {
      const { accesses, lifecycles } = mixedSample(seed);
      const want = [...referencePaired(accesses, lifecycles)].sort();
      expect([...pairedHandleRows(accesses, lifecycles)].sort(), `seed ${seed}`).toEqual(want);
    }
  });

  it("settles 20k DELETE accesses on one reused handle in under 1 s", () => {
    const rows: HandleLifecycleRow[] = [];
    const times: number[] = [];
    for (let i = 0; i < 20_000; i++) {
      times.push(i * 1000);
      rows.push({ id: `o${i}`, at: i * 1000 - 1, kind: "open", info: true });
      rows.push({ id: `d${i}`, at: i * 1000 + 1, kind: "delete", info: true });
    }
    const t = performance.now();
    const out = pairedHandleRows(new Map([["k", times]]), new Map([["k", rows]]));
    expect(performance.now() - t).toBeLessThan(1000);
    expect(out.size).toBe(40_000);
  });

  it("settles 20k accesses and 20k deletes all in one second in under 1 s", () => {
    const rows: HandleLifecycleRow[] = [{ id: "o", at: 0, kind: "open", info: true }];
    for (let i = 0; i < 20_000; i++) rows.push({ id: `d${i}`, at: 5, kind: "delete", info: true });
    const times = Array.from({ length: 20_000 }, () => 5);
    const t = performance.now();
    const out = pairedHandleRows(new Map([["k", times]]), new Map([["k", rows]]));
    expect(performance.now() - t).toBeLessThan(1000);
    expect(out.size).toBe(20_001);
  });
});
