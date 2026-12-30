import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { SPAWNED_CHILD_NOTE } from "../../src/analysis/collectorChildren.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { eventMatchesExclude, eventMatchesSearch } from "../../src/analysis/searchFilter.js";
import { tagTableLabels } from "../../src/analysis/superTimeline.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { isAbortError } from "../../src/analysis/abortable.js";
import { WorkTracker } from "../../src/analysis/pendingWork.js";

const DatabaseSync = loadDatabaseSync();

function ev(p: Partial<ForensicEvent> & { id: string; timestamp: string }): ForensicEvent {
  return {
    description: "d",
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

describe("SuperTimelineStore", () => {
  let cases: CaseStore;
  let store: SuperTimelineStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-super-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 100000);
  });

  it("query on an empty case returns an empty result", async () => {
    const r = await store.query("c1", {});
    const nothing = { events: [], total: 0, origins: [], hosts: [], labelsAvailable: [] };
    expect(r).toEqual({ ...nothing, version: expect.any(String) }); // #4389: the store stamp
  });

  // #2217: the Sigma coverage card's origin counts, from one GROUP BY over the super rows only.
  it("originCounts counts super rows per origin, maps a missing origin to Unknown, and skips other kinds", async () => {
    expect(await store.originCounts("c1")).toEqual([]);
    await store.append("c1", [
      ev({ id: "a1", timestamp: "2026-06-01T00:00:00Z", sources: ["AWS CloudTrail"] }),
      ev({ id: "a2", timestamp: "2026-06-01T00:00:01Z", sources: ["AWS CloudTrail"] }),
      ev({ id: "m1", timestamp: "2026-06-01T00:00:02Z", artifactName: "Windows.NTFS.MFT" }),
      ev({ id: "u1", timestamp: "2026-06-01T00:00:03Z" }),
    ]);
    const db = new DatabaseSync(join(cases.stateDir("c1"), "investigation.sqlite"));
    db.prepare(
      "INSERT INTO entities (kind, entity_id, ordinal, source, payload) VALUES ('event', 'f1', 999, 'AWS CloudTrail', '{}')",
    ).run();
    db.close();
    expect(await store.originCounts("c1")).toEqual([
      { origin: "AWS CloudTrail", events: 2 },
      { origin: "Unknown", events: 1 },
      { origin: "Windows.NTFS.MFT", events: 1 },
    ]);
  });

  it("append persists events; query returns them; re-append dedups by id", async () => {
    await store.append("c1", [
      ev({ id: "e1", timestamp: "2026-06-01T00:00:00Z", artifactName: "Windows.NTFS.MFT" }),
    ]);
    await store.append("c1", [
      ev({ id: "e1", timestamp: "2026-06-01T00:00:00Z" }),
      ev({ id: "e2", timestamp: "2026-06-02T00:00:00Z" }),
    ]);
    const r = await store.query("c1", {});
    expect(r.total).toBe(2);
    expect(r.events.map((e) => e.id)).toEqual(["e1", "e2"]);
  });

  it("enforces the cap, keeping the newest events", async () => {
    const small = new SuperTimelineStore(cases, 2);
    await small.append("c1", [
      ev({ id: "old", timestamp: "2026-06-01T00:00:00Z" }),
      ev({ id: "mid", timestamp: "2026-06-02T00:00:00Z" }),
      ev({ id: "new", timestamp: "2026-06-03T00:00:00Z" }),
    ]);
    const r = await small.query("c1", {});
    expect(r.total).toBe(2);
    expect(new Set(r.events.map((e) => e.id))).toEqual(new Set(["mid", "new"]));
  });

  it("prunes labels for events evicted by the cap", async () => {
    const small = new SuperTimelineStore(cases, 1);
    await small.append("c1", [ev({ id: "old", timestamp: "2026-06-01T00:00:00Z" })]);
    await small.setLabels("c1", "old", ["key-evidence"]);
    // Appending past the cap evicts "old"; its orphaned label entry must be pruned, not left to leak.
    await small.append("c1", [ev({ id: "new", timestamp: "2026-06-03T00:00:00Z" })]);
    const r = await small.query("c1", {});
    expect(new Set(r.events.map((e) => e.id))).toEqual(new Set(["new"]));
    // The evicted event's label is gone (nothing carries it), so it no longer facets or filters.
    expect(r.labelsAvailable).toEqual([]);
    const filtered = await small.query("c1", { labels: ["key-evidence"] });
    expect(filtered.total).toBe(0);
  });

  // #932 item 12 — undated rows sort LAST, and the cap evicts in INSERTION order.
  //
  // Before: `coalesce(timestamp_ms, MIN)` put every undated row FIRST in every read (page one of
  // any query was the rows with no clock) and evicted them first at the cap, so an undated import
  // was the first thing the case forgot. Flipping the sentinel alone would let undated rows pin the
  // cap (they would count as the newest rows forever and every later dated row would be evicted on
  // arrival), so retention is insertion order: no class of row is "newest" by construction.
  it("sorts undated rows after every dated row, in insertion order among themselves", async () => {
    await store.append("c1", [
      ev({ id: "u1", timestamp: "", description: "undated one" }),
      ev({ id: "d2", timestamp: "2026-06-02T00:00:00Z" }),
      ev({ id: "u2", timestamp: "", description: "undated two" }),
      ev({ id: "d1", timestamp: "2026-06-01T00:00:00Z" }),
    ]);
    const r = await store.query("c1", {});
    expect(r.events.map((e) => e.id)).toEqual(["d1", "d2", "u1", "u2"]);
  });

  it("keeps undated rows inside a time window, after the dated ones", async () => {
    await store.append("c1", [
      ev({ id: "u1", timestamp: "", description: "undated" }),
      ev({ id: "d1", timestamp: "2026-06-01T00:00:00Z" }),
      ev({ id: "d9", timestamp: "2026-09-01T00:00:00Z" }),
    ]);
    const r = await store.query("c1", { from: "2026-05-01T00:00:00Z", to: "2026-07-01T00:00:00Z" });
    expect(r.events.map((e) => e.id)).toEqual(["d1", "u1"]);
  });

  it("pages across the dated→undated boundary without a repeat or a skip", async () => {
    const dated = [1, 2, 3].map((n) => ev({ id: `d${n}`, timestamp: `2026-06-0${n}T00:00:00Z` }));
    const undated = [1, 2, 3].map((n) => ev({ id: `u${n}`, timestamp: "", description: `undated ${n}` }));
    await store.append("c1", [...undated, ...dated]);
    const seen: string[] = [];
    for await (const batch of store.eventBatches("c1", 2)) seen.push(...batch.map((e) => e.id));
    expect(seen).toEqual(["d1", "d2", "d3", "u1", "u2", "u3"]);
  });

  it("evicts the oldest-IMPORTED row at the cap, not the oldest-dated one", async () => {
    const small = new SuperTimelineStore(cases, 2);
    // Inserted newest-dated first: date order says "new" should go, insertion order says "new" stays.
    await small.append("c1", [
      ev({ id: "new", timestamp: "2026-06-03T00:00:00Z" }),
      ev({ id: "mid", timestamp: "2026-06-02T00:00:00Z" }),
    ]);
    await small.append("c1", [ev({ id: "old", timestamp: "2026-06-01T00:00:00Z" })]);
    const r = await small.query("c1", {});
    expect(new Set(r.events.map((e) => e.id))).toEqual(new Set(["mid", "old"]));
  });

  it("does not evict an undated row for being undated", async () => {
    const small = new SuperTimelineStore(cases, 2);
    await small.append("c1", [
      ev({ id: "d1", timestamp: "2026-06-01T00:00:00Z" }),
      ev({ id: "d2", timestamp: "2026-06-02T00:00:00Z" }),
    ]);
    const retained = await small.append("c1", [ev({ id: "u1", timestamp: "", description: "undated" })]);
    expect(retained).toBe(1);
    const r = await small.query("c1", {});
    expect(r.events.map((e) => e.id)).toEqual(["d2", "u1"]); // d1 was imported first, so d1 went
  });

  it("reports the rows RETAINED after eviction, never the rows inserted", async () => {
    const small = new SuperTimelineStore(cases, 4);
    await small.append("c1", [
      ev({ id: "a", timestamp: "2026-06-01T00:00:00Z" }),
      ev({ id: "b", timestamp: "2026-06-02T00:00:00Z" }),
    ]);
    // Five more against a cap of four: the two old rows go, and so does the first of this batch.
    const retained = await small.append(
      "c1",
      [1, 2, 3, 4, 5].map((n) => ev({ id: `n${n}`, timestamp: `2026-07-0${n}T00:00:00Z` })),
    );
    expect(retained).toBe(4);
    const r = await small.query("c1", {});
    expect(r.total).toBe(4);
    expect(r.events.map((e) => e.id)).toEqual(["n2", "n3", "n4", "n5"]);
    // A batch that is entirely a re-import inserts nothing and reports nothing.
    expect(await small.append("c1", [ev({ id: "n5", timestamp: "2026-07-05T00:00:00Z" })])).toBe(0);
  });

  // #1535 — a row a NAMED rule deliberately graded Info is evidence the case set aside, and an Info
  // row lives ONLY here. It goes behind ordinary telemetry in the eviction order. "Behind", not
  // "never", and not unboundedly: the tests below pin all three clauses.
  describe("set-aside rows are evicted last", () => {
    const aside = (id: string, timestamp: string) =>
      ev({ id, timestamp, description: `${id}: net.exe users${SPAWNED_CHILD_NOTE}` });

    it("evicts ordinary Info first and keeps the set-aside row behind it", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [
        ev({ id: "bulk1", timestamp: "2026-06-01T00:00:00Z", description: "b1" }),
        aside("kept", "2026-06-02T00:00:00Z"),
        ev({ id: "bulk2", timestamp: "2026-06-03T00:00:00Z", description: "b2" }),
        ev({ id: "bulk3", timestamp: "2026-06-04T00:00:00Z", description: "b3" }),
      ]);
      const r = await small.query("c1", {});
      expect(new Set(r.events.map((e) => e.id))).toEqual(new Set(["kept", "bulk3"]));
    });

    it("evicts a set-aside row once they fill the tier — evicted last, not never", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [
        aside("aside-old", "2026-06-01T00:00:00Z"),
        aside("aside-new", "2026-06-02T00:00:00Z"),
        ev({ id: "bulk", timestamp: "2026-06-03T00:00:00Z", description: "b" }),
      ]);
      const r = await small.query("c1", {});
      // A cap of 2 reserves one row of headroom, so the tier holds one; the earlier-imported
      // set-aside row went with the ordinary rows.
      expect(new Set(r.events.map((e) => e.id))).toEqual(new Set(["aside-new", "bulk"]));
    });

    it("never lets set-aside rows freeze the store against new telemetry", async () => {
      const small = new SuperTimelineStore(cases, 4);
      await small.append(
        "c1",
        [1, 2, 3, 4].map((n) => aside(`a${n}`, `2026-06-0${n}T00:00:00Z`)),
      );
      // The cap is full of set-aside rows. A fresh ordinary row must still land.
      const retained = await small.append("c1", [
        ev({ id: "fresh", timestamp: "2026-07-01T00:00:00Z", description: "fresh" }),
      ]);
      expect(retained).toBe(1);
      expect((await small.query("c1", {})).events.map((e) => e.id)).toContain("fresh");
    });

    it("gives a Low-or-above copy no priority: its original is in the forensic timeline", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [
        ev({ id: "graded", timestamp: "2026-06-01T00:00:00Z", severity: "High", description: "g" }),
        aside("kept", "2026-06-02T00:00:00Z"),
        ev({ id: "bulk", timestamp: "2026-06-03T00:00:00Z", description: "b" }),
      ]);
      expect(new Set((await small.query("c1", {})).events.map((e) => e.id))).toEqual(
        new Set(["kept", "bulk"]),
      );
    });

    it("refuses a row that carries the note but was never demoted (Critical keeps its grade)", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [
        ev({
          id: "critical-note",
          timestamp: "2026-06-01T00:00:00Z",
          severity: "Critical",
          description: `crit${SPAWNED_CHILD_NOTE}`,
        }),
        ev({ id: "bulk1", timestamp: "2026-06-02T00:00:00Z", description: "b1" }),
        ev({ id: "bulk2", timestamp: "2026-06-03T00:00:00Z", description: "b2" }),
      ]);
      expect(new Set((await small.query("c1", {})).events.map((e) => e.id))).toEqual(
        new Set(["bulk1", "bulk2"]),
      );
    });

    it("reads the DESCRIPTION, not the whole payload — a marker in the raw message buys nothing", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [
        ev({
          id: "quoted",
          timestamp: "2026-06-01T00:00:00Z",
          description: "q",
          message: `raw${SPAWNED_CHILD_NOTE}`,
        }),
        ev({ id: "bulk1", timestamp: "2026-06-02T00:00:00Z", description: "b1" }),
        ev({ id: "bulk2", timestamp: "2026-06-03T00:00:00Z", description: "b2" }),
      ]);
      expect(new Set((await small.query("c1", {})).events.map((e) => e.id))).toEqual(
        new Set(["bulk1", "bulk2"]),
      );
    });

    it("derives the relation before a protection reconcile can enforce the cap on upgrade", async () => {
      // The open that upgrades a case runs both reconciles. Protection's enforces the cap as soon
      // as it releases a row, so if set-aside membership were derived after it, the legacy rows the
      // backfill is about to claim would already be gone.
      const big = new SuperTimelineStore(cases, 10);
      await big.append("c1", [
        aside("legacy", "2026-06-01T00:00:00Z"),
        ev({ id: "bulk1", timestamp: "2026-06-02T00:00:00Z", description: "b1" }),
        ev({ id: "bulk2", timestamp: "2026-06-03T00:00:00Z", description: "b2" }),
      ]);
      // Star two rows, then rewind the case: the relation and both sync stamps go, so the next open
      // re-derives protection (releasing the stars, which enforces the cap) and set-aside together.
      expect(await big.protect("c1", "bulk1")).toBe(true);
      const db = new DatabaseSync(join(cases.stateDir("c1"), "investigation.sqlite"));
      db.exec(
        "DELETE FROM super_set_aside; DELETE FROM super_protected; " +
          "DELETE FROM storage_meta WHERE key IN ('super_set_aside_sync','super_protected_sync');",
      );
      db.close();
      const small = new SuperTimelineStore(cases, 2);
      expect(await small.query("c1", { limit: 0 })).toBeTruthy(); // one read is enough to migrate
      expect((await small.query("c1", {})).events.map((e) => e.id)).toContain("legacy");
    });

    it("re-derives the relation for rows a case already held when the registry changes", async () => {
      const big = new SuperTimelineStore(cases, 10);
      await big.append("c1", [
        aside("legacy", "2026-06-01T00:00:00Z"),
        ev({ id: "bulk1", timestamp: "2026-06-02T00:00:00Z", description: "b1" }),
      ]);
      // Rewind the case to how it looks before a new demoter ships: the relation is empty and the
      // registry fingerprint is gone, exactly as an upgraded case opens.
      const db = new DatabaseSync(join(cases.stateDir("c1"), "investigation.sqlite"));
      db.exec("DELETE FROM super_set_aside; DELETE FROM storage_meta WHERE key='super_set_aside_sync';");
      db.close();
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [ev({ id: "bulk2", timestamp: "2026-06-03T00:00:00Z", description: "b2" })]);
      // Without the re-derive "legacy" is the oldest row and goes first; with it, bulk1 goes.
      expect(new Set((await small.query("c1", {})).events.map((e) => e.id))).toEqual(
        new Set(["legacy", "bulk2"]),
      );
    });

    it("a protected set-aside row does not consume the tier", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [aside("starred-aside", "2026-06-01T00:00:00Z")]);
      expect(await small.protect("c1", "starred-aside")).toBe(true);
      // The tier holds one row and the protected one must not be it: the unprotected set-aside row
      // still outranks the ordinary rows.
      await small.append("c1", [
        aside("kept", "2026-06-02T00:00:00Z"),
        ev({ id: "bulk1", timestamp: "2026-06-03T00:00:00Z", description: "b1" }),
        ev({ id: "bulk2", timestamp: "2026-06-04T00:00:00Z", description: "b2" }),
      ]);
      const ids = new Set((await small.query("c1", {})).events.map((e) => e.id));
      expect(ids).toEqual(new Set(["starred-aside", "kept", "bulk2"]));
    });

    it("a starred row still outranks a set-aside row", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [ev({ id: "starred", timestamp: "2026-06-01T00:00:00Z", description: "s" })]);
      expect(await small.protect("c1", "starred")).toBe(true);
      await small.append("c1", [
        aside("aside", "2026-06-02T00:00:00Z"),
        ev({ id: "bulk1", timestamp: "2026-06-03T00:00:00Z", description: "b1" }),
        ev({ id: "bulk2", timestamp: "2026-06-04T00:00:00Z", description: "b2" }),
      ]);
      const ids = new Set((await small.query("c1", {})).events.map((e) => e.id));
      expect(ids).toEqual(new Set(["starred", "aside", "bulk2"]));
    });
  });

  describe("the cap says what it dropped", () => {
    const aside = (id: string, timestamp: string) =>
      ev({ id, timestamp, description: `${id}: net.exe users${SPAWNED_CHILD_NOTE}` });

    it("append still returns only the retained count", async () => {
      const small = new SuperTimelineStore(cases, 2);
      const retained = await small.append("c1", [
        ev({ id: "a", timestamp: "2026-06-01T00:00:00Z", description: "a" }),
        ev({ id: "b", timestamp: "2026-06-02T00:00:00Z", description: "b" }),
        ev({ id: "c", timestamp: "2026-06-03T00:00:00Z", description: "c" }),
      ]);
      expect(retained).toBe(2);
    });

    it("appendReporting reports the count, the set-aside share and the evicted event-time span", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [aside("x1", "2026-06-01T00:00:00Z"), aside("x2", "2026-06-05T00:00:00Z")]);
      const result = await small.appendReporting("c1", [aside("x3", "2026-06-09T00:00:00Z")]);
      expect(result.retained).toBe(1);
      expect(result.evicted.count).toBe(1);
      // It lost the tier to the headroom, but it is still a row a rule set aside, and the analyst
      // is told that. Reporting the ORDERING flag would have called this loss ordinary telemetry.
      expect(result.evicted.setAside).toBe(1);
      expect(result.evicted.from).toBe("2026-06-01T00:00:00Z");
      expect(result.evicted.to).toBe("2026-06-01T00:00:00Z");
    });

    it("counts the set-aside rows the cap had to take", async () => {
      const small = new SuperTimelineStore(cases, 2);
      await small.append("c1", [aside("x1", "2026-06-01T00:00:00Z"), aside("x2", "2026-06-05T00:00:00Z")]);
      // Two fresh ordinary rows plus the two above is four against a cap of two: one ordinary row
      // and one over-share set-aside row go.
      const result = await small.appendReporting("c1", [
        ev({ id: "n1", timestamp: "2026-06-09T00:00:00Z", description: "n1" }),
        ev({ id: "n2", timestamp: "2026-06-10T00:00:00Z", description: "n2" }),
      ]);
      expect(result.evicted.count).toBe(2);
      expect(result.evicted.setAside).toBe(1);
      expect(result.evicted.from).toBe("2026-06-01T00:00:00Z");
      expect(result.evicted.to).toBe("2026-06-09T00:00:00Z");
    });

    it("reports no eviction when the cap took nothing", async () => {
      const result = await store.appendReporting("c1", [ev({ id: "a", timestamp: "2026-06-01T00:00:00Z" })]);
      expect(result.evicted).toEqual({ count: 0, setAside: 0, from: "", to: "" });
    });

    it("keeps a durable per-case total that survives the append it came from", async () => {
      const small = new SuperTimelineStore(cases, 1);
      await small.append("c1", [
        ev({ id: "a", timestamp: "2026-06-01T00:00:00Z", description: "a" }),
        ev({ id: "b", timestamp: "2026-06-02T00:00:00Z", description: "b" }),
      ]);
      await small.append("c1", [ev({ id: "c", timestamp: "2026-06-03T00:00:00Z", description: "c" })]);
      const meta = await small.meta("c1");
      expect(meta.evictedTotal).toBe(2);
      expect(meta.lastEviction?.count).toBe(1);
      expect(meta.lastEviction?.at).toMatch(/^\d{4}-/);
    });

    it("reports an all-undated eviction as a count with no span", async () => {
      const small = new SuperTimelineStore(cases, 1);
      await small.append("c1", [ev({ id: "u1", timestamp: "", description: "u1" })]);
      const result = await small.appendReporting("c1", [ev({ id: "u2", timestamp: "", description: "u2" })]);
      expect(result.evicted.count).toBe(1);
      expect(result.evicted.from).toBe("");
      expect(result.evicted.to).toBe("");
    });
  });

  it("keeps labels for events retained after a cap append", async () => {
    const small = new SuperTimelineStore(cases, 2);
    await small.append("c1", [ev({ id: "a", timestamp: "2026-06-02T00:00:00Z" })]);
    await small.setLabels("c1", "a", ["keep"]);
    await small.append("c1", [ev({ id: "b", timestamp: "2026-06-03T00:00:00Z" })]); // "a" still retained under cap 2
    const r = await small.query("c1", { labels: ["keep"] });
    expect(r.events.map((e) => e.id)).toEqual(["a"]);
  });

  it("get returns one event by id or null", async () => {
    await store.append("c1", [ev({ id: "e1", timestamp: "2026-06-01T00:00:00Z" })]);
    expect((await store.get("c1", "e1"))?.id).toBe("e1");
    expect(await store.get("c1", "nope")).toBeNull();
  });

  it("setLabels persists labels; query filters by them", async () => {
    await store.append("c1", [
      ev({ id: "e1", timestamp: "2026-06-01T00:00:00Z" }),
      ev({ id: "e2", timestamp: "2026-06-02T00:00:00Z" }),
    ]);
    await store.setLabels("c1", "e2", ["key-evidence"]);
    const r = await store.query("c1", { labels: ["key-evidence"] });
    expect(r.events.map((e) => e.id)).toEqual(["e2"]);
    const all = await store.query("c1", {});
    expect(all.labelsAvailable).toEqual(["key-evidence"]);
  });

  // Regression: append() is a read-modify-write (load -> merge -> atomicWrite). The import route
  // fires it once per imported file, so two imports finishing close together used to read the same
  // base array and the second write clobbered the first — rows vanished silently. atomicWrite makes
  // each write crash-safe, not serialized; only a per-case lock makes concurrent appends additive.
  it("serializes concurrent appends so no batch is clobbered", async () => {
    const batches = Array.from({ length: 12 }, (_, b) =>
      Array.from({ length: 5 }, (_, i) =>
        ev({
          id: `b${b}e${i}`,
          timestamp: `2026-06-0${(b % 9) + 1}T00:0${i}:00Z`,
          description: `batch ${b} event ${i}`,
        }),
      ),
    );
    await Promise.all(batches.map((batch) => store.append("c1", batch)));
    const r = await store.query("c1", {});
    expect(r.total).toBe(60);
    // Every batch must be represented — a clobber shows up as whole batches missing, not stray rows.
    for (let b = 0; b < 12; b++) {
      expect(r.events.filter((e) => e.id.startsWith(`b${b}e`))).toHaveLength(5);
    }
  });

  it("serializes concurrent setLabels so no label is clobbered", async () => {
    await store.append(
      "c1",
      Array.from({ length: 6 }, (_, i) => ev({ id: `L${i}`, timestamp: `2026-06-0${i + 1}T00:00:00Z` })),
    );
    await Promise.all(Array.from({ length: 6 }, (_, i) => store.setLabels("c1", `L${i}`, [`tag${i}`])));
    const r = await store.query("c1", {});
    expect(r.labelsAvailable.sort()).toEqual(["tag0", "tag1", "tag2", "tag3", "tag4", "tag5"]);
  });

  it("keeps SQLite authoritative when the retained legacy file is later damaged", async () => {
    await store.append("c1", [ev({ id: "e1", timestamp: "2026-06-01T00:00:00Z" })]);
    await writeFile(join(cases.stateDir("c1"), "super-timeline.json"), "{ not json", "utf8");
    const r = await store.query("c1", {});
    expect(r.total).toBe(1);
    expect(r.events[0].id).toBe("e1");
  });

  it("migrates legacy events and labels before the first indexed query", async () => {
    await writeFile(
      join(cases.stateDir("c1"), "super-timeline.json"),
      JSON.stringify([
        ev({ id: "legacy", timestamp: "2026-06-01T00:00:00Z", artifactName: "Windows.Events" }),
      ]),
    );
    await writeFile(
      join(cases.stateDir("c1"), "super-timeline-labels.json"),
      JSON.stringify({
        legacy: ["key-evidence"],
      }),
    );

    const r = await store.query("c1", { labels: ["key-evidence"] });
    expect(r.events.map((event) => event.id)).toEqual(["legacy"]);
    expect(r.labelsAvailable).toEqual(["key-evidence"]);
  });

  it("gives migrated legacy rows the retention age the old store implied: oldest-dated goes first", async () => {
    // The old JSON cap re-sorted the array newest-first, so array position is not append age. A
    // migrated store must not evict the NEWEST legacy row on the next append past the cap.
    await writeFile(
      join(cases.stateDir("c1"), "super-timeline.json"),
      JSON.stringify([
        ev({ id: "newest", timestamp: "2026-06-03T00:00:00Z" }),
        ev({ id: "undated", timestamp: "" }),
        ev({ id: "oldest", timestamp: "2026-06-01T00:00:00Z" }),
      ]),
    );
    const small = new SuperTimelineStore(cases, 3);
    await small.append("c1", [ev({ id: "fresh", timestamp: "2026-06-02T00:00:00Z" })]);
    const r = await small.query("c1", {});
    expect(new Set(r.events.map((e) => e.id))).toEqual(new Set(["newest", "undated", "fresh"]));
  });

  // #1429. query() used to answer every page by scanning and JSON-parsing the whole store — count,
  // facets and page all came out of one pass over every row — and the scan's cursor defeated the
  // time index, so each 1,000-row page re-sorted the whole table. 100k rows: 92 s for a first page
  // of 100; 446k rows: never. The count, the facets and the page now come out of SQL when no text
  // filter is set. These pin that the SQL path answers exactly what the scan path answered.
  describe("the indexed query path (#1429)", () => {
    // Dated and undated rows, three origins (one row with no origin at all → "Unknown"), two hosts
    // plus a host-less row, a sidecar label, a tag-derived label that OVERRIDES the sidecar for one
    // event, and a star.
    async function seed() {
      await store.append("c1", [
        ev({
          id: "d1",
          timestamp: "2026-06-01T00:00:00Z",
          artifactName: "Windows.NTFS.MFT",
          asset: "HOST-A",
        }),
        ev({
          id: "d2",
          timestamp: "2026-06-02T00:00:00Z",
          artifactName: "Windows.NTFS.MFT",
          asset: "HOST-B",
        }),
        ev({ id: "d3", timestamp: "2026-06-03T00:00:00Z", sources: ["Sysmon"], asset: "HOST-A" }),
        ev({ id: "d4", timestamp: "2026-09-01T00:00:00Z", artifactName: "Windows.Registry.UserAssist" }),
        ev({
          id: "u1",
          timestamp: "",
          description: "undated one",
          artifactName: "Windows.NTFS.MFT",
          asset: "HOST-A",
        }),
        ev({ id: "u2", timestamp: "", description: "undated two" }),
      ]);
      await store.setLabels("c1", "d2", ["key-evidence"]);
      await store.setLabels("c1", "u1", ["noise", "starred"]);
    }
    // The route's tag-derived map: d3 gains a label the sidecar never had, and u1's sidecar labels
    // are replaced (an id present in the map uses the map's labels, nothing else).
    const labelMap = { d3: ["key-evidence"], u1: ["from-tags"] };

    // Forcing the scan path: an exclude term that matches nothing changes no result, but it does
    // switch query() onto the row-by-row path. Every query below is answered both ways and must agree.
    async function both(q: Parameters<typeof store.query>[1], map?: Parameters<typeof store.query>[2]) {
      const fast = await store.query("c1", q, map);
      const scanned = await store.query("c1", { ...q, excludeText: ["zzz-matches-nothing"] }, map);
      expect(scanned).toEqual(fast);
      return fast;
    }

    it("orders dated rows first, then undated in insertion order, with an offset that crosses the boundary", async () => {
      await seed();
      expect((await both({})).events.map((e) => e.id)).toEqual(["d1", "d2", "d3", "d4", "u1", "u2"]);
      expect((await both({ offset: 3, limit: 2 })).events.map((e) => e.id)).toEqual(["d4", "u1"]);
      expect((await both({ offset: 5, limit: 2 })).events.map((e) => e.id)).toEqual(["u2"]);
      expect((await both({ offset: 9, limit: 2 })).events).toEqual([]);
      expect((await both({ offset: 3, limit: 2 })).total).toBe(6);
    });

    it("facets come from the time window alone, not from the origin/host/label selection", async () => {
      await seed();
      const r = await both({ origins: ["Sysmon"] });
      expect(r.events.map((e) => e.id)).toEqual(["d3"]);
      expect(r.total).toBe(1);
      expect(r.origins).toEqual(["Sysmon", "Unknown", "Windows.NTFS.MFT", "Windows.Registry.UserAssist"]);
      expect(r.hosts).toEqual(["(no host)", "HOST-A", "HOST-B"]);
      expect(r.labelsAvailable).toEqual(["key-evidence", "noise"]); // the star is never a facet
    });

    it("a time window narrows the facets, keeps undated rows, and counts only what it keeps", async () => {
      await seed();
      const r = await both({ from: "2026-05-01T00:00:00Z", to: "2026-07-01T00:00:00Z" });
      expect(r.events.map((e) => e.id)).toEqual(["d1", "d2", "d3", "u1", "u2"]);
      expect(r.total).toBe(5);
      expect(r.origins).toEqual(["Sysmon", "Unknown", "Windows.NTFS.MFT"]);
    });

    it("filters by origin, excluded origin and excluded host on the stored columns", async () => {
      await seed();
      expect((await both({ origins: ["Windows.NTFS.MFT", "Unknown"] })).events.map((e) => e.id)).toEqual([
        "d1",
        "d2",
        "u1",
        "u2",
      ]);
      expect((await both({ exclude: ["Windows.NTFS.MFT"] })).events.map((e) => e.id)).toEqual([
        "d3",
        "d4",
        "u2",
      ]);
      expect((await both({ excludeHosts: ["HOST-A"] })).events.map((e) => e.id)).toEqual(["d2", "d4", "u2"]);
      expect((await both({ excludeHosts: ["(no host)"] })).events.map((e) => e.id)).toEqual([
        "d1",
        "d2",
        "d3",
        "u1",
      ]);
    });

    it("filters by label, tagged-only and starred from the sidecar", async () => {
      await seed();
      expect((await both({ labels: ["key-evidence"] })).events.map((e) => e.id)).toEqual(["d2"]);
      expect((await both({ labels: ["noise", "key-evidence"] })).events.map((e) => e.id)).toEqual([
        "d2",
        "u1",
      ]);
      expect((await both({ taggedOnly: true })).events.map((e) => e.id)).toEqual(["d2", "u1"]);
      expect((await both({ starred: true })).events.map((e) => e.id)).toEqual(["u1"]);
      expect(
        (await both({ starred: true, taggedOnly: true, labels: ["noise"] })).events.map((e) => e.id),
      ).toEqual(["u1"]);
    });

    it("hides rows carrying any excluded label, on the same precedence (#2487)", async () => {
      await seed();
      expect((await both({ excludeLabels: ["noise"] })).events.map((e) => e.id)).toEqual([
        "d1",
        "d2",
        "d3",
        "d4",
        "u2",
      ]);
      expect((await both({ excludeLabels: ["key-evidence", "noise"] })).total).toBe(4);
      // The map wins for its ids: d3 is hidden by its map label, u1's sidecar "noise" no longer counts.
      expect((await both({ excludeLabels: ["key-evidence"] }, labelMap)).events.map((e) => e.id)).toEqual([
        "d1",
        "d4",
        "u1",
        "u2",
      ]);
      expect((await both({ excludeLabels: ["noise"] }, labelMap)).total).toBe(6);
      // The facets stay window-wide whatever is hidden.
      expect((await both({ excludeLabels: ["noise"] })).labelsAvailable).toEqual(["key-evidence", "noise"]);
    });

    it("an id in the tag map uses the map's labels instead of the sidecar; every other id keeps the sidecar", async () => {
      await seed();
      const r = await both({ labels: ["key-evidence"] }, labelMap);
      expect(r.events.map((e) => e.id)).toEqual(["d2", "d3"]);
      expect(r.labelsAvailable).toEqual(["from-tags", "key-evidence"]); // u1's sidecar "noise" is gone
      expect((await both({ starred: true }, labelMap)).events).toEqual([]); // u1's star lived in the sidecar
      expect((await both({ taggedOnly: true }, labelMap)).events.map((e) => e.id)).toEqual([
        "d2",
        "d3",
        "u1",
      ]);
      expect(
        (await both({ labels: ["from-tags"], from: "2026-08-01T00:00:00Z" }, labelMap)).events.map(
          (e) => e.id,
        ),
      ).toEqual(["u1"]);
    });

    // #2070: the route no longer loads every tag to build the map; the worker reads the case's tag
    // table directly. Seeded with the same labels the map names, every answer must be identical —
    // on the indexed path and the scan path (both()) alike.
    async function seedTags() {
      await new TagsStore(cases).addMany("c1", [
        { targetType: "event", targetId: "d3", author: "analyst", label: "key-evidence" },
        // A tagger tag counts as a label exactly like an analyst one (the old map held both).
        { targetType: "event", targetId: "u1", author: "tagger:rule-1", label: "from-tags" },
        // Not an event tag: never a super-timeline label, as before.
        { targetType: "finding", targetId: "d2", author: "analyst", label: "finding-only" },
      ]);
    }

    it("labels read from the tag table agree with the tag map, with no map passed (#2070)", async () => {
      await seed();
      await seedTags();
      const queries: Parameters<typeof store.query>[1][] = [
        {},
        { labels: ["key-evidence"] },
        { labels: ["from-tags", "noise"] },
        { labels: ["finding-only"] },
        { taggedOnly: true },
        { starred: true },
        { labels: ["from-tags"], from: "2026-08-01T00:00:00Z" },
        { from: "2026-06-02T12:00:00Z", to: "2026-06-30T00:00:00Z" },
        { taggedOnly: true, offset: 1, limit: 1 },
        { excludeLabels: ["from-tags"] },
        { excludeLabels: ["key-evidence", "noise"] },
      ];
      for (const q of queries) {
        const label = JSON.stringify(q);
        expect(await both(q, tagTableLabels()), label).toEqual(await both(q, labelMap));
      }
      // Tag over sidecar: u1's sidecar star does not count once u1 carries an event tag.
      expect((await both({ starred: true }, tagTableLabels())).events).toEqual([]);
      expect((await both({}, tagTableLabels())).labelsAvailable).toEqual(["from-tags", "key-evidence"]);
    });

    it("a star kept in the tag table is filtered but never a facet (#2070)", async () => {
      await seed();
      await new TagsStore(cases).addMany("c1", [
        { targetType: "event", targetId: "d4", author: "analyst", label: "starred" },
      ]);
      const r = await both({ starred: true }, tagTableLabels());
      expect(r.events.map((e) => e.id)).toEqual(["d4", "u1"]);
      expect(r.labelsAvailable).toEqual(["key-evidence", "noise"]);
      expect((await both({ taggedOnly: true }, tagTableLabels())).events.map((e) => e.id)).toEqual([
        "d2",
        "u1",
      ]);
    });

    it("an unmigrated tag table falls back to the caller's map (#2070)", async () => {
      await seed();
      // A tags.json the writer has not migrated yet: hold the migration back for these queries.
      await writeFile(
        join(cases.stateDir("c1"), "tags.json"),
        JSON.stringify([
          {
            id: "t1",
            targetType: "event",
            targetId: "d3",
            label: "legacy-file",
            author: "a",
            createdAt: "x",
          },
        ]),
      );
      const request = caseSqliteWorker.request.bind(caseSqliteWorker);
      vi.spyOn(caseSqliteWorker, "request").mockImplementation(async (message) =>
        (message as { op?: string }).op === "migrateSuper" ? undefined : request(message),
      );
      const fallback = vi.fn(async () => labelMap);
      try {
        const r = await store.query("c1", { labels: ["key-evidence"] }, tagTableLabels(fallback));
        expect(r.events.map((e) => e.id)).toEqual(["d2", "d3"]);
        expect(r.labelsAvailable).toEqual(["from-tags", "key-evidence"]);
        const scanned = await store.query(
          "c1",
          { labels: ["key-evidence"], excludeText: ["zzz-matches-nothing"] },
          tagTableLabels(fallback),
        );
        expect(scanned).toEqual(r);
        expect(fallback).toHaveBeenCalled();
      } finally {
        vi.restoreAllMocks();
      }
    });

    it("text search and exclude keep their row-by-row semantics on top of the column filters", async () => {
      await seed();
      const r = await store.query("c1", { search: "undated", exclude: ["Unknown"] });
      expect(r.events.map((e) => e.id)).toEqual(["u1"]);
      expect(r.total).toBe(1);
      expect((await store.query("c1", { excludeText: ["undated"] })).events.map((e) => e.id)).toEqual([
        "d1",
        "d2",
        "d3",
        "d4",
      ]);
    });

    it("answers the first page of a large store in bounded time", async () => {
      // 50,000 rows shaped like a real MFT/UserAssist import: mostly undated, ~1 KB payloads. The
      // pre-#1429 path took ~25 s here and grew quadratically (92 s at 100k); the bound is generous
      // so a slow CI runner passes, and a return to the scan-everything shape still fails it.
      const pad = "x".repeat(900);
      for (let b = 0; b < 50000; b += 5000) {
        await store.append(
          "c1",
          Array.from({ length: 5000 }, (_, i) => {
            const n = b + i;
            return ev({
              id: `big-${n}`,
              timestamp: n % 4 === 0 ? new Date(Date.UTC(2026, 0, 1, 0, 0, 0) + n * 1000).toISOString() : "",
              description: `row ${n} ${pad}`,
              artifactName: `Windows.Art${n % 5}`,
              asset: n % 3 === 0 ? "HOST-A" : "HOST-B",
            });
          }),
        );
      }
      const started = performance.now();
      const r = await store.query("c1", { offset: 0, limit: 100 });
      const elapsed = performance.now() - started;
      expect(r.total).toBe(50000);
      expect(r.events).toHaveLength(100);
      expect(r.origins).toHaveLength(5);
      expect(elapsed, `first page took ${Math.round(elapsed)} ms`).toBeLessThan(3000);
    }, 240_000);
  });

  it("caps one query page while cursor batches cover the complete store", async () => {
    const events = Array.from({ length: 650 }, (_, i) =>
      ev({ id: `e${i}`, timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString() }),
    );
    await store.append("c1", events);

    const page = await store.query("c1", {});
    expect(page.total).toBe(650);
    expect(page.events).toHaveLength(500);
    let batched = 0;
    for await (const batch of store.eventBatches("c1", 73)) batched += batch.length;
    expect(batched).toBe(650);
  });

  describe("#2140 sourceRecordId discriminates distinct records", () => {
    const rec = (id: string, recordId?: string) =>
      ev({
        id,
        timestamp: "2026-06-01T00:00:00Z",
        description: "Network connection detected",
        asset: "WS-01",
        ...(recordId ? { sourceRecordId: recordId } : {}),
      });

    it("keeps two rows with the same time, text and host but different record ids", async () => {
      await store.append("c1", [rec("a", "evtx:Sysmon:1"), rec("b", "evtx:Sysmon:2")]);
      const r = await store.query("c1", {});
      expect(r.total).toBe(2);
      expect(r.events.map((e) => e.id).sort()).toEqual(["a", "b"]);
    });

    it("a re-import of those records with fresh ids does not double them (#26)", async () => {
      await store.append("c1", [rec("1a", "evtx:Sysmon:1"), rec("1b", "evtx:Sysmon:2")]);
      await store.append("c1", [rec("2a", "evtx:Sysmon:1"), rec("2b", "evtx:Sysmon:2")]);
      const r = await store.query("c1", {});
      expect(r.total).toBe(2);
      expect(r.events.map((e) => e.id).sort()).toEqual(["1a", "1b"]);
    });

    it("still folds same-key rows that carry no record id", async () => {
      await store.append("c1", [rec("a"), rec("b")]);
      expect((await store.query("c1", {})).total).toBe(1);
    });

    it("a row stored without a record id (pre-#2140 key) is not duplicated by a re-import that has one", async () => {
      await store.append("c1", [rec("old")]);
      await store.append("c1", [rec("new", "evtx:Sysmon:1")]);
      const r = await store.query("c1", {});
      expect(r.total).toBe(1);
      expect(r.events.map((e) => e.id)).toEqual(["old"]);
    });
  });
});

describe("SuperTimelineStore.collect (#1444)", () => {
  let cases: CaseStore;
  let store: SuperTimelineStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-super-collect-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 100000);
  });

  it("keeps only what `pick` returns, across page boundaries, dated and undated", async () => {
    const dated = Array.from({ length: 7 }, (_, i) =>
      ev({ id: `d${i}`, timestamp: `2026-06-0${i + 1}T00:00:00Z`, asset: i % 2 ? "odd" : "even" }),
    );
    const undated = [
      ev({ id: "u1", timestamp: "", asset: "odd" }),
      ev({ id: "u2", timestamp: "", asset: "even" }),
    ];
    await store.append("c1", [...undated, ...dated]);
    const odd = await store.collect("c1", (e) => (e.asset === "odd" ? e.id : undefined), 3);
    expect(odd).toEqual(["d1", "d3", "d5", "u1"]);
  });

  it("returns an empty array for an empty case and never materializes the events", async () => {
    let seen = 0;
    const out = await store.collect("c1", () => {
      seen += 1;
      return undefined;
    });
    expect(out).toEqual([]);
    expect(seen).toBe(0);
  });

  it("has no whole-timeline read: `all` is gone so no route can load a capped case at once", () => {
    expect((store as unknown as Record<string, unknown>).all).toBeUndefined();
  });

  // #2128: tls-graph runs collect beside its whole-case load. Untracked and unsignalled, the scan
  // kept going for a departed client after the gate had freed the request's slot.
  describe("abort signal and work tracking (#2128)", () => {
    const rows = Array.from({ length: 9 }, (_, i) =>
      ev({ id: `r${i}`, timestamp: `2026-06-0${i + 1}T00:00:00Z` }),
    );

    it("rejects with an AbortError and picks nothing when the signal is already aborted", async () => {
      await store.append("c1", rows);
      const ctl = new AbortController();
      ctl.abort();
      const pick = vi.fn(() => undefined);
      const err = await store.collect("c1", pick, 3, ctl.signal).catch((e: unknown) => e);
      expect(isAbortError(err)).toBe(true);
      expect(pick).not.toHaveBeenCalled();
    });

    it("stops before the remaining batches once the signal aborts mid-scan", async () => {
      await store.append("c1", rows);
      const ctl = new AbortController();
      const seen: string[] = [];
      const err = await store
        .collect(
          "c1",
          (e) => {
            seen.push(e.id);
            if (seen.length === 3) ctl.abort();
            return e.id;
          },
          3,
          ctl.signal,
        )
        .catch((e: unknown) => e);
      expect(isAbortError(err)).toBe(true);
      expect(seen).toHaveLength(3);
    });

    it("is counted on the ambient work tracker until it settles", async () => {
      await store.append("c1", rows);
      const tracker = new WorkTracker();
      const running = tracker.run(() => store.collect("c1", (e) => e.id, 3));
      expect(tracker.pending).toBe(1);
      await expect(running).resolves.toHaveLength(9);
      expect(tracker.pending).toBe(0);
    });
  });
});

// #1508. A learned hostname rename re-homes the forensic rows at the settle seam, but the
// super-timeline holds its own copies (dual-written, or Info rows that live only here) and nothing
// rewrote them: the raw record kept showing the former name beside the current one. `rehome`
// rewrites a stored row in place — payload, host column and content key together — so the host
// facet, `get` and the content dedup all follow the new name.
describe("SuperTimelineStore.rehome (#1508)", () => {
  const OLD = "WS-OLD";
  const NEW = "WS-NEW";
  const TS = "2026-06-01T00:00:00Z";
  let cases: CaseStore;
  let store: SuperTimelineStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-super-rehome-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 100000);
  });

  const stored = () => [
    ev({ id: "e1", timestamp: TS, description: "logon", asset: OLD, assetRecord: OLD }),
    ev({ id: "e2", timestamp: TS, description: "service start", asset: OLD, assetRecord: OLD }),
    ev({ id: "other", timestamp: TS, description: "zeek", asset: "WS-THIRD" }),
  ];
  const rehomed = (e: ForensicEvent): ForensicEvent => ({
    ...e,
    asset: NEW,
    description: `${e.description} [logged under former hostname ${OLD}]`,
  });

  it("rewrites the payload, the host facet and the content key of the rows it is given", async () => {
    await store.append("c1", stored());
    const before = await store.meta("c1");
    const updated = await store.rehome("c1", stored().slice(0, 2).map(rehomed));
    expect(updated).toBe(2);

    const r = await store.query("c1", {});
    expect(r.hosts).toEqual([NEW, "WS-THIRD"]);
    expect(r.total).toBe(3);
    expect((await store.get("c1", "e1"))?.asset).toBe(NEW);
    expect((await store.get("c1", "e1"))?.description).toBe(`logon [logged under former hostname ${OLD}]`);
    const meta = await store.meta("c1", { hosts: 10 });
    expect(meta.hosts).toEqual([NEW, "WS-THIRD"]);
    expect(meta.generation).toBeGreaterThan(before.generation); // live views refresh
    // The content key follows: a later row with the re-homed content is a duplicate, and one under
    // the former name no longer collides with anything.
    expect(await store.append("c1", [ev({ ...rehomed(stored()[0]), id: "dup" })])).toBe(0);
    expect(await store.append("c1", [ev({ ...stored()[0], id: "under-old" })])).toBe(1);
    // The typed read path sees the new host too.
    const byHost = await store.queryIndexed("c1", { host: NEW });
    expect(byHost.entities.map((e) => e.id).sort()).toEqual(["e1", "e2"]);
  });

  it("skips an id the store does not hold, and leaves the generation alone when nothing changed", async () => {
    await store.append("c1", stored());
    const before = await store.meta("c1");
    expect(await store.rehome("c1", [rehomed(ev({ id: "ghost", timestamp: TS, asset: OLD }))])).toBe(0);
    expect(await store.rehome("c1", [])).toBe(0);
    expect((await store.meta("c1")).generation).toBe(before.generation);
    expect((await store.get("c1", "e1"))?.asset).toBe(OLD);
  });
});

// #2069: a text search used to stream, parse and upgrade EVERY row in the window (~5 s at 70k rows,
// match or no match). It now narrows the read with the forensic timeline's #1914 SQL prefilter and
// takes the window-wide facets from SQL; every row-level JS predicate still decides. The reference
// below is the old behaviour, computed in-test: the matcher over every row as the store hands it back.
describe("SuperTimelineStore text search prefilter (#2069)", () => {
  let cases: CaseStore;
  let store: SuperTimelineStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-super-search-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 100000);
  });
  afterEach(() => vi.restoreAllMocks());

  /** Counts the rows every scanSuper response carried out of the worker. */
  function countScannedRows(): { rows: number } {
    const seen = { rows: 0 };
    const original = caseSqliteWorker.request.bind(caseSqliteWorker);
    vi.spyOn(caseSqliteWorker, "request").mockImplementation(async (message) => {
      const result = await original(message);
      if ((message as { op?: string }).op === "scanSuper")
        seen.rows += ((result as { rows?: unknown[] }).rows ?? []).length;
      return result;
    });
    return seen;
  }

  it("narrows the read to rows whose stored JSON can match", async () => {
    await store.append(
      "c1",
      Array.from({ length: 50 }, (_, i) =>
        ev({
          id: `e${i}`,
          timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString(),
          description: i === 17 ? "Suspicious service install" : `routine row ${i}`,
          artifactName: i % 2 ? "Windows.EventLogs.Hayabusa" : "Windows.NTFS.MFT",
          asset: i % 2 ? "HOST-A" : "HOST-B",
        }),
      ),
    );
    const seen = countScannedRows();
    const r = await store.query("c1", { search: "susp" });
    expect(r.events.map((e) => e.id)).toEqual(["e17"]);
    expect(r.total).toBe(1);
    expect(r.origins).toEqual(["Windows.EventLogs.Hayabusa", "Windows.NTFS.MFT"]);
    expect(r.hosts).toEqual(["HOST-A", "HOST-B"]);
    expect(seen.rows, "rows parsed out of the worker").toBeLessThanOrEqual(2);
  });

  it("an excludeText-only query still reads every row (no sound prefilter)", async () => {
    await store.append(
      "c1",
      Array.from({ length: 10 }, (_, i) =>
        ev({
          id: `e${i}`,
          timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString(),
          description: `r${i}`,
        }),
      ),
    );
    const seen = countScannedRows();
    const r = await store.query("c1", { excludeText: ["r3"] });
    expect(r.total).toBe(9);
    expect(seen.rows).toBe(10);
  });

  const VALUES = [
    "C:\\Windows\\Temp\\evil.ps1",
    "CORP\\ADMİN — logon",
    "TEMP\\\u212Aeylogger.dll",
    "plain ascii description",
    "Suspicious service install",
    "em dash — only",
  ];

  async function seedParity() {
    await store.append(
      "c1",
      VALUES.map((description, i) =>
        ev({
          id: `v${i}`,
          timestamp: i === 3 ? "" : new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString(),
          description,
          artifactName: i % 2 ? "Windows.EventLogs.Hayabusa" : "Windows.NTFS.MFT",
          asset: i % 3 ? "HOST-A" : undefined,
          processName: "svc.exe",
        }),
      ).concat([
        ev({
          id: "legacy",
          timestamp: "2026-02-01T00:00:00Z",
          description: "logon — legacy",
          processName: "svc.exe",
        }),
        ev({
          id: "edge",
          timestamp: "2026-02-02T00:00:00Z",
          description: "logon — edge",
          processName: "svc.exe",
        }),
      ]),
    );
    await store.setLabels("c1", "v0", ["key-evidence"]);
    // Rows as an older build left them: one with no canonical envelope (the read-time upgrade
    // synthesises one), one an audited edge writer stored without its provenance stamp.
    const db = new DatabaseSync(join(cases.stateDir("c1"), "investigation.sqlite"));
    try {
      const rows = db.prepare("SELECT row_id, payload FROM entities WHERE kind='superTimeline'").all() as {
        row_id: number;
        payload: string;
      }[];
      for (const row of rows) {
        const event = JSON.parse(row.payload) as ForensicEvent & { canonical?: Record<string, unknown> };
        if (event.id === "legacy") delete event.canonical;
        else if (event.id === "edge" && event.canonical)
          event.canonical = {
            ...event.canonical,
            producer: { importer: "network", parserVersion: "1", mappingVersion: "t" },
            network: { source: { address: "203.0.113.9" } },
          };
        else continue;
        db.prepare("UPDATE entities SET payload=? WHERE row_id=?").run(JSON.stringify(event), row.row_id);
      }
    } finally {
      db.close();
    }
  }

  const TERMS = [
    "C:\\Windows\\Temp",
    "\\temp\\",
    "admin",
    "admi\u0307n",
    "keylogger",
    "KEYLOGGER",
    "edge-observed",
    "observed",
    "description",
    "svc.exe",
    "logon —",
    "zzzzqq",
  ];

  it("returns exactly what the old full-scan matcher returned, with the same facets", async () => {
    await seedParity();
    const all = await store.collect("c1", (e) => e);
    expect(all.find((e) => e.id === "edge")?.canonical?.network?.source?.provenance).toBe("edge-observed");
    expect(all.find((e) => e.id === "legacy")?.canonical).toBeTruthy();
    const facets = await store.query("c1", { limit: 0 });
    for (const term of TERMS) {
      for (const excludeText of [undefined, ["legacy"]]) {
        const expected = all.filter(
          (e) => eventMatchesSearch(e, term) && !(excludeText && eventMatchesExclude(e, excludeText)),
        );
        const r = await store.query("c1", { search: term, excludeText, limit: 1000 });
        const label = `${JSON.stringify(term)} excl=${JSON.stringify(excludeText)}`;
        expect(r.events, label).toEqual(expected);
        expect(r.total, label).toBe(expected.length);
        expect(r.origins, label).toEqual(facets.origins);
        expect(r.hosts, label).toEqual(facets.hosts);
        expect(r.labelsAvailable, label).toEqual(facets.labelsAvailable);
      }
    }
    // A JSON key is not a value: "description" must not match every row.
    expect((await store.query("c1", { search: "description" })).events.map((e) => e.id)).toEqual(["v3"]);
  });

  it("facets stay window-wide under a search, with and without a tag map", async () => {
    await seedParity();
    const window = { from: "2026-01-31T00:00:00Z", to: "2026-03-01T00:00:00Z" };
    for (const map of [undefined, { v1: ["from-tags"] }]) {
      const r = await store.query("c1", { search: "keylogger" }, map);
      expect(r.events.map((e) => e.id)).toEqual(["v2"]);
      expect(r.origins).toEqual(["Unknown", "Windows.EventLogs.Hayabusa", "Windows.NTFS.MFT"]);
      expect(r.hosts).toEqual(["(no host)", "HOST-A"]);
      expect(r.labelsAvailable).toEqual(map ? ["from-tags", "key-evidence"] : ["key-evidence"]);
      const windowed = await store.query("c1", { search: "keylogger", ...window }, map);
      expect(windowed.events).toEqual([]);
      const plain = await store.query("c1", { ...window, limit: 0 }, map);
      expect(windowed.origins).toEqual(plain.origins);
      expect(windowed.hosts).toEqual(plain.hosts);
      expect(windowed.labelsAvailable).toEqual(plain.labelsAvailable);
    }
  });

  it("a search keeps the tag table's labels when no map is sent (#2070)", async () => {
    await seedParity();
    await new TagsStore(cases).addMany("c1", [
      { targetType: "event", targetId: "v2", author: "tagger:rule-1", label: "from-tags" },
      { targetType: "event", targetId: "v0", author: "analyst", label: "starred" },
    ]);
    const map = { v2: ["from-tags"], v0: ["starred"] };
    for (const q of [
      { search: "keylogger", labels: ["from-tags"] },
      { search: "keylogger", taggedOnly: true },
      { search: "svc.exe", starred: true },
      { search: "svc.exe", labels: ["key-evidence"] },
      { search: "keylogger" },
    ]) {
      const fromTable = await store.query("c1", q, tagTableLabels());
      expect(fromTable, JSON.stringify(q)).toEqual(await store.query("c1", q, map));
    }
    const r = await store.query("c1", { search: "keylogger", labels: ["from-tags"] }, tagTableLabels());
    expect(r.events.map((e) => e.id)).toEqual(["v2"]);
    // v0's sidecar "key-evidence" gives way to its event tag (a star, never a facet).
    expect(r.labelsAvailable).toEqual(["from-tags"]);
  });
});

// #2069 (reopened): a BROAD term matches every row, so the prefilter above cannot shrink the read
// and the exact count still parsed every row — 5.7 s at 70k rows for one page. The dashboard route
// opts into the forensic search's count ceiling: once the page is full and the count has passed
// it, the scan stops and the total is a floor. Internal callers (Jev review, Jev build window,
// viewSummary) pass no ceiling and keep the exact total.
describe("SuperTimelineStore text-path count ceiling (#2069)", () => {
  const CEILING = 5;
  const ROWS = 12;
  let cases: CaseStore;
  let store: SuperTimelineStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-super-ceiling-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 100000);
  });

  async function seed(count: number): Promise<void> {
    await store.append(
      "c1",
      Array.from({ length: count }, (_, i) =>
        ev({
          id: `e${String(i).padStart(2, "0")}`,
          timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString(),
          description: `Suspicious row ${i}`,
        }),
      ),
    );
  }

  const textFilters: { name: string; q: { search?: string; excludeText?: string[] } }[] = [
    { name: "search", q: { search: "susp" } },
    { name: "excludeText", q: { excludeText: ["zzz-matches-nothing"] } },
  ];

  for (const { name, q } of textFilters) {
    it(`${name}: past the ceiling the page is unchanged and the total is a floor`, async () => {
      await seed(ROWS);
      const exact = await store.query("c1", { ...q, limit: 2 });
      const capped = await store.query("c1", { ...q, limit: 2, countCeiling: CEILING });
      expect(capped.events.map((e) => e.id)).toEqual(exact.events.map((e) => e.id));
      expect(capped.total).toBe(CEILING);
      expect(capped.totalIsLowerBound).toBe(true);
      // No ceiling asked for: the exact count the internal callers depend on.
      expect(exact.total).toBe(ROWS);
      expect(exact.totalIsLowerBound).toBeUndefined();
    });

    it(`${name}: exactly the ceiling is an exact total, not a floor`, async () => {
      await seed(CEILING);
      const r = await store.query("c1", { ...q, limit: 2, countCeiling: CEILING });
      expect(r.total).toBe(CEILING);
      expect(r.totalIsLowerBound).toBeUndefined();
    });

    it(`${name}: an offset past the ceiling still returns the right page`, async () => {
      await seed(ROWS);
      const offset = 2 * CEILING;
      const r = await store.query("c1", { ...q, offset, limit: 2, countCeiling: CEILING });
      expect(r.events.map((e) => e.id)).toEqual(["e10", "e11"]);
      expect(r.total).toBeGreaterThanOrEqual(offset + r.events.length);
    });
  }
});
