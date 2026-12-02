import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { mergeDelta, type WindowContext } from "../../src/analysis/stateMerge.js";
import { mergeDeltaYielding } from "../../src/analysis/mergeYielding.js";
import { mergeIndexStamp, mergeIntoCase, mergeStampFor } from "../../src/analysis/caseMerge.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import { PROVENANCE_NOTE } from "../../src/analysis/ntfsStreams.js";
import {
  HostDuplicateDismissalStore,
  withDistinctBareHosts,
} from "../../src/analysis/hostDuplicateDismissals.js";

// #3248: every merge entry (full, yielding, incremental, the index's stability flag) honours the
// analyst's "different hosts" decision, and a dismiss or undo invalidates the stored merge index.
const EAST = "ws01.east.example.test";
const SHA = "d".repeat(64);
const DISMISSED: ReadonlySet<string> = new Set(["ws01"]);

function ev(id: string, timestamp: string, p: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp,
    description: `row ${id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}
const delta = (events: ForensicEvent[]) =>
  deltaSchema.parse({
    findings: [],
    iocs: [],
    mitreTechniques: [],
    forensicEvents: events,
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
  });
const bare = () => ev("1e1", "2026-01-01T00:00:00Z", { asset: "ws01", sha256: SHA, sources: ["EDR"] });
const east = () => ev("1e2", "2026-01-01T05:00:00Z", { asset: EAST, sha256: SHA, sources: ["Velociraptor"] });
const base = { windowSequence: -1, timestamp: "2026-09-30T00:00:00Z", sourceScreenshots: ["x"] };

describe("merge paths honour a dismissed bare/FQDN pair (#3248)", () => {
  let dir: string;
  let cases: CaseStore;
  let store: StateStore;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "dfir-dismissed-"));
    cases = new CaseStore(dir);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new StateStore(cases);
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("the full and the yielding merge keep the pair apart with the set, and join it without", async () => {
    const d = delta([bare(), east()]);
    const empty = await store.load("c1");
    const ctx: WindowContext = { ...base, distinctBareHosts: DISMISSED };
    expect(mergeDelta(empty, d, ctx).forensicTimeline).toHaveLength(2);
    expect((await mergeDeltaYielding(empty, d, ctx)).forensicTimeline).toHaveLength(2);
    expect(mergeDelta(empty, d, base).forensicTimeline).toHaveLength(1);
  });

  it("the incremental merge gives the full merge's timeline for the probe rows", async () => {
    const ctx: WindowContext = { ...base, distinctBareHosts: DISMISSED };
    const seed = delta([ev("0e1", "2025-12-01T00:00:00Z", { asset: "ws09" })]);
    await mergeIntoCase(store, "c1", seed, ctx, (s) => mergeDelta(s, seed, ctx));
    const d = delta([bare(), east()]);
    const full = mergeDelta(await store.load("c1"), d, ctx);
    const out = await mergeIntoCase(store, "c1", d, ctx, (s) => mergeDelta(s, d, ctx));
    expect(out.complete).toBe(false); // it took the incremental path
    const stored = (await store.load("c1")).forensicTimeline;
    expect(stored.map((e) => [e.id, e.asset])).toEqual(full.forensicTimeline.map((e) => [e.id, e.asset]));
    expect(stored).toHaveLength(3);
  });

  it("an undo invalidates the index: the next merge is a full one and folds the pair", async () => {
    const ctx: WindowContext = { ...base, distinctBareHosts: DISMISSED };
    const d = delta([bare(), east()]);
    await mergeIntoCase(store, "c1", d, ctx, (s) => mergeDelta(s, d, ctx));
    expect((await store.mergeSnapshot("c1"))?.meta?.stamp).toBe(mergeStampFor(DISMISSED));
    expect((await store.load("c1")).forensicTimeline).toHaveLength(2);
    // The analyst undoes the dismissal; an unrelated import follows.
    const next = delta([ev("2e1", "2026-02-01T00:00:00Z", { asset: "ws09" })]);
    const out = await mergeIntoCase(store, "c1", next, base, (s) => mergeDelta(s, next, base));
    expect(out.complete).toBe(true);
    const after = (await store.load("c1")).forensicTimeline;
    expect(after.filter((e) => e.sha256 === SHA)).toHaveLength(1); // as a full re-correlate gives
    expect((await store.mergeSnapshot("c1"))?.meta?.stamp).toBe(mergeIndexStamp());
  });

  it("no dismissals keep the plain stamp, so existing indexes stay valid", () => {
    expect(mergeStampFor(undefined)).toBe(mergeIndexStamp());
    expect(mergeStampFor(new Set())).toBe(mergeIndexStamp());
    expect(mergeStampFor(new Set(["b", "a"]))).toBe(mergeStampFor(new Set(["a", "b"])));
  });

  it("after a dismissal is recorded, an import through mergeIntoCase keeps the two rows apart", async () => {
    const dismissals = new HostDuplicateDismissalStore(cases);
    await dismissals.append("c1", {
      canonical: EAST,
      other: "ws01",
      dismissedAt: "2026-09-30T00:00:00Z",
      dismissedBy: "alice",
    });
    const ctx = await withDistinctBareHosts(dismissals, "c1", base as WindowContext);
    const d = delta([bare(), east()]);
    await mergeIntoCase(store, "c1", d, ctx, (s) => mergeDeltaYielding(s, d, ctx));
    expect((await store.load("c1")).forensicTimeline).toHaveLength(2);
  });

  it("the host-pairing passes give the same notes on the incremental and the full path (#3250)", async () => {
    const ctx: WindowContext = { ...base, distinctBareHosts: DISMISSED };
    const seed = delta([ev("0e1", "2025-12-01T00:00:00Z", { asset: "ws09" })]);
    await mergeIntoCase(store, "c1", seed, ctx, (s) => mergeDelta(s, seed, ctx));
    const markRow = ev("1e1", "2026-01-01T00:00:00Z", {
      description: `MFT: .\\Users\\x\\Downloads\\tool.exe — downloaded from the Internet zone (https://evil.example/tool.exe) — ${PROVENANCE_NOTE}`,
      path: "C:\\Users\\x\\Downloads\\tool.exe",
      sources: ["Sysmon"],
      asset: EAST,
    });
    const run = ev("1e2", "2026-01-01T00:00:03Z", {
      description: "Prefetch: TOOL.EXE executed (run 1×)",
      path: "\\VOLUME{01d5c3a4b5e6f7a8-1234abcd}\\USERS\\X\\DOWNLOADS\\TOOL.EXE",
      sources: ["Prefetch"],
      asset: "ws01",
    });
    const d = delta([markRow, run]);
    const full = mergeDelta(await store.load("c1"), d, ctx);
    const joined = mergeDelta(await store.load("c1"), d, base).forensicTimeline.find((e) => e.id === "1e1");
    expect(joined?.description).toContain("[download-marked file executed:"); // without the dismissal
    await mergeIntoCase(store, "c1", d, ctx, (s) => mergeDeltaYielding(s, d, ctx));
    const stored = (await store.load("c1")).forensicTimeline;
    const notes = (rows: ForensicEvent[]) => rows.map((e) => [e.id, e.description, e.severity]);
    expect(notes(stored)).toEqual(notes(full.forensicTimeline));
    expect(stored.find((e) => e.id === "1e1")?.description).not.toContain("[download-marked file executed:");
  });
});
