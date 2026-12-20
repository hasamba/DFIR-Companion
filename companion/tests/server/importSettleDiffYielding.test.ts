import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { outlineEvents } from "../../src/analysis/forensicRows.js";
import { diffTimeline } from "../../src/analysis/timelineDiff.js";
import { refreshRowFacts } from "../../src/analysis/rowFacts.js";
import { settleTimelineDiff } from "../../src/routes/importSettleDiff.js";

// #3965: the import receipt's timeline diff runs its per-row loops in slices that hand the event loop
// a turn. The receipt must be exactly what it was — sliced after every row (budget 0), never sliced
// (Infinity) and diffTimeline over the whole timeline give the same bytes — and a large case must no
// longer hold the loop for the whole diff.
//
// Every value is synthetic: documentation hosts (.example.test), no real names.

let dir: string;
let store: StateStore;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-settle-diff-yield-"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  store = new StateStore(cases);
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const TIMES = [
  "2026-01-01T00:00:00Z",
  "2026-01-01t00:00:00z",
  " 2026-01-02T00:00:00Z",
  "",
  "2026-01-03T00:00:00Z",
];
const TEXTS = ["svchost started", "SVCHOST  started", "cmd.exe /c whoami", "", "net user x /add", "dup"];
const SEVERITIES: Severity[] = ["Info", "Low", "Medium", "High"];
// #3951: the host is part of the key — rows that differ only by host count once per host.
const ASSETS = [undefined, "APP-01", "app-01.corp.example.test", "APP-02", " app-10 ", ""];

let serial = 0;
function randomEvent(r: () => number, id?: string): ForensicEvent {
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];
  const asset = pick(ASSETS);
  return {
    id: id ?? `x${serial++}`,
    timestamp: pick(TIMES),
    description: pick(TEXTS),
    severity: pick(SEVERITIES),
    ...(asset === undefined ? {} : { asset }),
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

/** What an import does to the case: appends, row rewrites, deletes, and a full re-sorted save. */
async function mutate(r: () => number, steps: number): Promise<void> {
  for (let s = 0; s < steps; s++) {
    const op = r();
    const state = await store.load("c1");
    const rows = state.forensicTimeline;
    if (op < 0.3) {
      await store.appendForensicEvents("c1", [randomEvent(r), randomEvent(r)]);
    } else if (op < 0.45 && rows.length) {
      const [row] = await store.forensicRowsById("c1", [rows[Math.floor(r() * rows.length)].id]);
      if (row) {
        const other = randomEvent(r);
        await store.updateForensicRows("c1", [
          { ...row, event: { ...row.event, description: other.description, asset: other.asset } },
        ]);
      }
    } else if (op < 0.6 && rows.length) {
      const outline = await store.forensicOutline("c1", false);
      const top = [...outline.rowIds].sort((a, b) => b - a).slice(0, 1 + Math.floor(r() * 2));
      await store.deleteForensicRows("c1", top);
    } else {
      const next = rows.filter(() => r() > 0.1).map((e) => (r() < 0.2 ? { ...randomEvent(r, e.id) } : e));
      next.push(randomEvent(r));
      next.sort((a, b) => String(a.timestamp).localeCompare(String(b.timestamp)));
      await store.save({ ...state, forensicTimeline: next });
    }
  }
}

describe("settleTimelineDiff in slices (#3965)", () => {
  it("gives the same receipt sliced after every row, never sliced, and as the whole-timeline diff", async () => {
    for (let seed = 1; seed <= 30; seed++) {
      for (const suffix of ["", "-wal", "-shm"])
        await rm(`${store.databasePath("c1")}${suffix}`, { force: true });
      const r = rng(seed);
      await store.save({
        ...emptyState("c1"),
        forensicTimeline: Array.from({ length: 40 }, () => randomEvent(r)),
      });
      await mutate(r, 2);
      if (seed % 2) await refreshRowFacts(store, "c1"); // odd seeds: facts known at capture
      await mutate(r, Math.floor(r() * 2));
      const baseline = await captureImportBaseline(store, "c1");
      const before = await store.forensicOutline("c1", true);
      try {
        await mutate(r, 1 + Math.floor(r() * 4));
        const after = await store.forensicOutline("c1", true);
        const expected = JSON.stringify(diffTimeline(outlineEvents(before), outlineEvents(after)));
        const sliced = await settleTimelineDiff(store, "c1", baseline, 0);
        const whole = await settleTimelineDiff(store, "c1", baseline, Infinity);
        expect(JSON.stringify(sliced), `seed ${seed}`).toBe(JSON.stringify(whole));
        expect(JSON.stringify(sliced.timelineDiff), `seed ${seed}`).toBe(expected);
      } finally {
        await releaseImportBaseline(store, baseline);
      }
    }
  }, 120_000);

  it("never blocks the event loop for the length of the whole diff on a large case", async () => {
    // A large case whose row facts were never computed: the diff reads and keys every row.
    const big: ForensicEvent[] = Array.from({ length: 40_000 }, (_, i) => ({
      id: `b${i}`,
      timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
      description: `process start ${i % 997} on port ${i}`,
      severity: "Medium",
      asset: `WKS-${i % 23}.example.test`,
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));
    await store.save({ ...emptyState("c1"), forensicTimeline: big });
    const baseline = await captureImportBaseline(store, "c1");
    try {
      await store.appendForensicEvents(
        "c1",
        big.slice(0, 5000).map((e, i) => ({ ...e, id: `n${i}`, asset: `SRV-${i % 7}.example.test` })),
      );
      const h = monitorEventLoopDelay({ resolution: 5 });
      h.enable();
      const t0 = performance.now();
      const got = await settleTimelineDiff(store, "c1", baseline);
      const wall = performance.now() - t0;
      h.disable();
      const maxBlockMs = h.max / 1e6;
      console.log(`[3965] diff ${wall.toFixed(0)} ms, longest block ${maxBlockMs.toFixed(0)} ms`);
      expect(got.timelineDiff.added.length).toBe(5000);
      // A share of the diff's own wall time, so a slower CI host scales both sides.
      expect(maxBlockMs).toBeLessThan(wall * 0.2);
    } finally {
      await releaseImportBaseline(store, baseline);
    }
  }, 120_000);
});
