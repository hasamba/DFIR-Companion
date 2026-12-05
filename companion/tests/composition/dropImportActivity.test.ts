import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import type { DropFileStat } from "../../src/analysis/dropScan.js";
import type { ImportCounts } from "../../src/analysis/importNotification.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { runDropSweep, type DropOutcome, type DropSweepDeps } from "../../src/composition/dropBatch.js";
import { dropActivityHook, logDropImportActivity } from "../../src/composition/dropImportNotify.js";
import { buildZip, huntTree } from "../helpers/huntExportFixture.js";
import { makeHarness } from "../helpers/dropHuntHarness.js";
import { pollFor } from "../helpers/poll.js";

// #3368: a drop-folder import of a loose file, a hunt zip or a small-file batch writes the same one
// "import" activity entry an Import-button upload writes. A dropped offline collection already writes
// its own (#3357), so the sweep does not add a second. Synthetic data only.

const THOR = JSON.stringify({
  level: "Warning",
  module: "Filescan",
  message: "Suspicious file",
  time: "2026-05-02T10:00:00Z",
  file: "C:\\Temp\\a.exe",
});

async function activityStore(): Promise<ActivityLogStore> {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-drop-activity-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return new ActivityLogStore(store);
}

const entriesOf = (activity: ActivityLogStore) => activity.load("c1", { category: "import" });

async function entriesAfter(activity: ActivityLogStore, n: number) {
  return pollFor(`${n} import activity entr(ies)`, async () => {
    const e = await entriesOf(activity);
    return e.length >= n ? e : null;
  });
}

function sweepDeps(
  outcomes: Record<string, DropOutcome>,
  calls: [string, ImportCounts | undefined][],
): DropSweepDeps {
  return {
    caseId: "c1",
    dropDir: "/nonexistent-drop",
    processFile: async (f) => outcomes[f.relpath],
    moveDropFile: async () => undefined,
    forget: () => undefined,
    progress: () => undefined,
    resolveImportKind: () => "unknown",
    recordImportFailure: () => undefined,
    onSettledImport: (label, counts) => void calls.push([label, counts]),
  };
}

describe("the drop import's activity entry text (#3368)", () => {
  it("names the file and its event and IOC counts", async () => {
    const activity = await activityStore();
    logDropImportActivity({ activityLogStore: activity }, "c1", "host-a/thor.json", {
      added: 3,
      highCritical: 1,
      iocsAdded: 2,
    });
    const [e] = await entriesAfter(activity, 1);
    expect(e).toMatchObject({ category: "import", action: "import" });
    expect(e.detail).toBe("drop folder (host-a/thor.json) — +3 event(s), +2 IOC(s)");
  });

  it("says a count is not available rather than writing a false zero", async () => {
    const activity = await activityStore();
    logDropImportActivity({ activityLogStore: activity }, "c1", "a.json", { added: 3, highCritical: 0 });
    logDropImportActivity({ activityLogStore: activity }, "c1", "b.json", undefined);
    const details = (await entriesAfter(activity, 2)).map((e) => e.detail).sort();
    expect(details).toEqual([
      "drop folder (a.json) — +3 event(s), IOC count not available",
      "drop folder (b.json) — event and IOC counts are not available",
    ]);
  });

  it("the hook writes through the case's activity sink", async () => {
    const activity = await activityStore();
    const pings: string[] = [];
    const hook = dropActivityHook("c1", { activityLogStore: activity, onActivity: (c) => pings.push(c) });
    hook.onSettledImport?.("x.json", { added: 1, highCritical: 0, iocsAdded: 0 });
    const [e] = await entriesAfter(activity, 1);
    expect(e.detail).toBe("drop folder (x.json) — +1 event(s), +0 IOC(s)");
    expect(pings).toEqual(["c1"]);
  });
});

describe("which drop outcomes write an entry (#3368)", () => {
  it("only a finished evidence import that did not log its own", async () => {
    const counts = { added: 2, highCritical: 1, iocsAdded: 1 };
    const outcomes: Record<string, DropOutcome> = {
      "a.json": { ok: true, counts },
      "collection.zip": { ok: true, counts, selfLogged: true },
      "shot.png": { ok: true },
      "cap.pcap": { ok: true, submitted: "handed to a tool" },
      "hunt.zip": { ok: false, deferred: "resumes next sweep" },
      "raw.evtx": { ok: false, pending: { relpath: "raw.evtx", ext: ".evtx", configured: false } as never },
      "bad.json": { ok: false, reason: "unrecognized" },
    };
    const files = Object.keys(outcomes).map((relpath): DropFileStat => ({ relpath, size: 10, mtimeMs: 1 }));
    const calls: [string, ImportCounts | undefined][] = [];
    await runDropSweep(files, sweepDeps(outcomes, calls));
    expect(calls).toEqual([["a.json", counts]]);
  });

  it("a file that returned no counts still writes an entry, with its counts unknown", async () => {
    const calls: [string, ImportCounts | undefined][] = [];
    await runDropSweep(
      [{ relpath: "a.json", size: 10, mtimeMs: 1 }],
      sweepDeps({ "a.json": { ok: true } }, calls),
    );
    expect(calls).toEqual([["a.json", undefined]]);
  });

  it("a small-file batch writes exactly one entry for all its files", async () => {
    const dropDir = await mkdtemp(join(tmpdir(), "dfir-drop-batch-activity-"));
    const names = ["a.json.gz", "b.json.gz", "c.json.gz"];
    for (const n of names) await writeFile(join(dropDir, n), gzipSync('{"Records":[]}'));
    const counts = { added: 6, highCritical: 0, iocsAdded: 2 };
    const calls: [string, ImportCounts | undefined][] = [];
    await runDropSweep(
      names.map((relpath) => ({ relpath, size: 40, mtimeMs: 1 })),
      {
        ...sweepDeps({}, calls),
        dropDir,
        resolveImportKind: () => "aws",
        dropBatch: {
          ingestDiskBatch: async (_c, req) => ({
            results: req.files.map((f) => ({ relpath: f.relpath, ok: true })),
            rest: [],
            counts,
          }),
          recoverDropBatch: async () => undefined,
        },
      },
    );
    expect(calls).toEqual([["drop batch (3 files)", counts]]);
  });
});

describe("a drop sweep end to end (#3368)", () => {
  it("a loose file writes one import entry with its counts", async () => {
    const activity = await activityStore();
    const h = await makeHarness({ activity });
    await writeFile(join(h.dropDir, "thor.json"), THOR);
    await h.sweep();
    await h.sweep();
    expect(h.calls).toHaveLength(1);
    const entries = await entriesAfter(activity, 1);
    expect(entries.map((e) => e.detail)).toEqual(["drop folder (thor.json) — +1 event(s), +0 IOC(s)"]);
  });

  it("a hunt zip writes one entry for all its result files", async () => {
    const activity = await activityStore();
    const h = await makeHarness({ activity });
    await writeFile(join(h.dropDir, "hunt.zip"), await buildZip(huntTree("perClientJson")));
    await h.sweep();
    await h.sweep();
    expect(h.calls).toHaveLength(9);
    const entries = await entriesAfter(activity, 1);
    expect(entries.map((e) => e.detail)).toEqual(["drop folder (hunt.zip) — +9 event(s), +0 IOC(s)"]);
  });
});
