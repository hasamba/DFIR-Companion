import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore, listedPending } from "../../src/analysis/dropStatus.js";

describe("DropStatusStore", () => {
  let store: DropStatusStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-dropstatus-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new DropStatusStore(cases);
  });

  it("returns an empty status when none exists", async () => {
    expect(await store.load("c1")).toEqual({
      lastSweepAt: "",
      dropPath: "",
      importedCount: 0,
      failedCount: 0,
      imported: [],
      failed: [],
      pendingRawInputs: [],
      pendingCount: 0,
      warnings: [],
    });
  });

  // #1824: a file that imported but whose JSON kind was only guessed.
  it("records sweep warnings, caps them, and reads a record written before them as []", async () => {
    const warnings = Array.from({ length: 205 }, (_, i) => ({ relpath: `w${i}.json`, reason: "guessed" }));
    await store.record("c1", { dropPath: "/d", imported: ["w0.json"], failed: [], warnings });
    const s = await store.load("c1");
    expect(s.warnings).toHaveLength(200);
    expect(s.warnings[0]).toEqual({ relpath: "w0.json", reason: "guessed" });
    expect((await store.clear("c1")).warnings).toEqual([]);
  });

  it("records a sweep (imported + failed) and loads it back", async () => {
    const at = "2026-06-29T12:00:00.000Z";
    await store.record(
      "c1",
      {
        dropPath: "/cases/c1/drop",
        imported: ["triage/prefetch.csv", "events.json"],
        failed: [{ relpath: "broken.bin", reason: "unrecognized file type" }],
      },
      at,
    );
    const s = await store.load("c1");
    expect(s.lastSweepAt).toBe(at);
    expect(s.dropPath).toBe("/cases/c1/drop");
    expect(s.importedCount).toBe(2);
    expect(s.failedCount).toBe(1);
    expect(s.imported).toEqual(["triage/prefetch.csv", "events.json"]);
    expect(s.failed).toEqual([{ relpath: "broken.bin", reason: "unrecognized file type" }]);
  });

  it("clears back to empty", async () => {
    await store.record("c1", { dropPath: "/x", imported: ["a"], failed: [] });
    await store.clear("c1");
    const s = await store.load("c1");
    expect(s.importedCount).toBe(0);
    expect(s.imported).toEqual([]);
    expect(s.lastSweepAt).toBe("");
  });
});

// #919: state/drop-status.json rides inside a whole-case archive and is restored verbatim, so the
// list of "raw files awaiting a tool" is attacker-controlled the moment an untrusted .dfircase is
// imported. POST /cases/:id/drop/run-pending joins each relpath onto drop/ and reads, uploads and
// MOVES the result, so an escaping relpath must never come out of load() at all.
describe("DropStatusStore — pendingRawInputs relpath guard (#919)", () => {
  it("load() drops a pending entry whose relpath escapes the drop folder and keeps the rest", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-dropstatus-919-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const poisoned = {
      lastSweepAt: "2026-09-11T00:00:00.000Z",
      dropPath: "/x",
      importedCount: 0,
      failedCount: 0,
      imported: [],
      failed: [],
      pendingRawInputs: [
        { relpath: "../../../../etc/cron.d/pwn", ext: ".evtx", suggestedTool: null, configured: true },
        { relpath: "triage/security.evtx", ext: ".evtx", suggestedTool: null, configured: true },
        { relpath: "C:\\Windows\\win.ini", ext: ".ini", suggestedTool: null, configured: true },
      ],
    };
    await writeFile(join(cases.stateDir("c1"), "drop-status.json"), JSON.stringify(poisoned), "utf8");

    const s = await new DropStatusStore(cases).load("c1");
    expect(s.pendingRawInputs).toEqual([
      { relpath: "triage/security.evtx", ext: ".evtx", suggestedTool: null, configured: true },
    ]);
  });
});

describe("DropStatusStore: records without warnings (#1824)", () => {
  it("loads a legacy record with no warnings field, and a malformed one, as []", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-dropstatus-legacy-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const file = join(cases.stateDir("c1"), "drop-status.json");
    await writeFile(file, JSON.stringify({ lastSweepAt: "t", imported: ["a.json"] }), "utf8");
    expect((await new DropStatusStore(cases).load("c1")).warnings).toEqual([]);
    await writeFile(file, JSON.stringify({ lastSweepAt: "t", warnings: "nope" }), "utf8");
    expect((await new DropStatusStore(cases).load("c1")).warnings).toEqual([]);
  });
});

// #3635: a waiting file removed from drop/ is pruned from the stored list without touching the rest.
describe("DropStatusStore.prunePending (#3635)", () => {
  const row = (relpath: string) => ({ relpath, ext: ".rawimg", suggestedTool: null, configured: false });
  let store: DropStatusStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-dropstatus-prune-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new DropStatusStore(cases);
  });

  it("removes only the gone rows and keeps the sweep time, counts and other lists", async () => {
    const at = "2026-12-01T10:00:00.000Z";
    await store.record(
      "c1",
      {
        dropPath: "/d",
        imported: ["a.csv"],
        failed: [{ relpath: "b.bin", reason: "unrecognized" }],
        pendingRawInputs: [row("x.rawimg"), row("y.rawimg")],
        warnings: [{ relpath: "a.csv", reason: "guessed" }],
      },
      at,
    );
    const before = await store.load("c1");
    expect(await store.prunePending("c1", ["x.rawimg"])).toBe(true);
    expect(await store.load("c1")).toEqual({
      ...before,
      pendingRawInputs: [row("y.rawimg")],
      pendingCount: 1,
    });
  });

  it("writes nothing and returns false when no row matches, or no status exists", async () => {
    expect(await store.prunePending("c1", ["x.rawimg"])).toBe(false);
    await store.record(
      "c1",
      { dropPath: "/d", imported: [], failed: [], pendingRawInputs: [row("y.rawimg")] },
      "t0",
    );
    expect(await store.prunePending("c1", ["x.rawimg"])).toBe(false);
    expect((await store.load("c1")).lastSweepAt).toBe("t0");
  });
});

// #3647: the waiting list is capped at 200 rows, but the total of waiting files stays exact.
describe("DropStatusStore: waiting total past the list cap (#3647)", () => {
  const row = (relpath: string) => ({ relpath, ext: ".evtx", suggestedTool: null, configured: false });
  const many = (n: number) => Array.from({ length: n }, (_, i) => row(`host/evt${i}.evtx`));
  let cases: CaseStore;
  let store: DropStatusStore;
  beforeEach(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-dropstatus-3647-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new DropStatusStore(cases);
  });
  const writeRaw = (body: unknown) =>
    writeFile(join(cases.stateDir("c1"), "drop-status.json"), JSON.stringify(body), "utf8");

  it("records the full waiting total beside the capped list, and reloads it", async () => {
    const recorded = await store.record("c1", {
      dropPath: "/d",
      imported: [],
      failed: [],
      pendingRawInputs: many(350),
    });
    expect(recorded.pendingRawInputs).toHaveLength(200);
    expect(recorded.pendingCount).toBe(350);
    const s = await store.load("c1");
    expect(s.pendingRawInputs).toHaveLength(200);
    expect(s.pendingCount).toBe(350);
  });

  it("prunes listed rows and lowers the total by the same number", async () => {
    const at = "2026-12-01T10:00:00.000Z";
    await store.record(
      "c1",
      { dropPath: "/d", imported: ["a.csv"], failed: [], pendingRawInputs: many(350) },
      at,
    );
    const gone = ["host/evt0.evtx", "host/evt1.evtx", "host/evt2.evtx"];
    expect(await store.prunePending("c1", gone)).toBe(true);
    const s = await store.load("c1");
    expect(s.pendingRawInputs).toHaveLength(197);
    expect(s.pendingCount).toBe(347);
    expect(s.lastSweepAt).toBe(at);
    expect(s.importedCount).toBe(1);
  });

  it("reads a record written before the total as the listed row count", async () => {
    await writeRaw({ lastSweepAt: "t", pendingRawInputs: many(5) });
    expect((await store.load("c1")).pendingCount).toBe(5);
  });

  it.each([-4, "x", 2, 1.5, null])("never reads a stored total of %j below the listed rows", async (bad) => {
    await writeRaw({ lastSweepAt: "t", pendingRawInputs: many(5), pendingCount: bad });
    expect((await store.load("c1")).pendingCount).toBe(5);
  });

  it("keeps a stored total above the listed rows", async () => {
    await writeRaw({ lastSweepAt: "t", pendingRawInputs: many(5), pendingCount: 40 });
    expect((await store.load("c1")).pendingCount).toBe(40);
  });

  it("clears the total to 0", async () => {
    await store.record("c1", { dropPath: "/d", imported: [], failed: [], pendingRawInputs: many(3) });
    expect((await store.clear("c1")).pendingCount).toBe(0);
    expect((await store.load("c1")).pendingCount).toBe(0);
  });
});

describe("listedPending (review of #3629)", () => {
  const row = (relpath: string, configured: boolean) => ({ relpath, configured });
  it("at or under the cap keeps the order as given", () => {
    const rows = [row("b", false), row("a", true)];
    expect(listedPending(rows)).toEqual(rows);
  });
  it("past the cap lists configured rows first, each group in its own order", () => {
    const none = Array.from({ length: 200 }, (_, i) => row(`n-${i}`, false));
    const out = listedPending([...none, row("y", true), row("z", true)]);
    expect(out).toHaveLength(200);
    expect(out.slice(0, 2).map((r) => r.relpath)).toEqual(["y", "z"]);
    expect(out.slice(2)).toEqual(none.slice(0, 198));
  });
});
