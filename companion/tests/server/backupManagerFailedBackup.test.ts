// #3179: a backup that fails after its database copy was written must leave nothing behind. The copy
// is a sidecar file the listing never shows (it only lists manifests), so a leaked one is never counted
// against the byte budget and never pruned — every hourly retry used to leak another full DB copy.
// pruneBackups also sweeps copies a crash left without a manifest, but never one a backup still builds.
import { describe, it, expect } from "vitest";
import { mkdir, mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { BackupManager, type BackupManagerDeps } from "../../src/storage/backupManager.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

const CFG = { retain: 24, preSynthRetain: 10, intervalMs: 0, maxBytes: 0 };

async function setup(deps: BackupManagerDeps = {}) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-backup-fail-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  await new StateStore(cases).save({ ...emptyState("c1"), lastSummary: "s" });
  const mgr = new BackupManager(cases, CFG, deps);
  return { cases, mgr, stateDir: cases.stateDir("c1") };
}

async function backupEntries(mgr: BackupManager): Promise<string[]> {
  try {
    return [...(await readdir(mgr.backupDir("c1")))].sort();
  } catch {
    return [];
  }
}

describe("a backup that fails partway (#3179)", () => {
  it("a damaged side file leaves no database copy behind, retry after retry", async () => {
    const { mgr, stateDir } = await setup();
    await writeFile(join(stateDir, "comments.json"), "{not json");
    await expect(mgr.createBackup("c1", "scheduled", "2026-07-01T00:00:00.000Z")).rejects.toThrow();
    await expect(mgr.createBackup("c1", "scheduled", "2026-07-01T01:00:00.000Z")).rejects.toThrow();
    const left = await backupEntries(mgr);
    expect(left.filter((n) => n.endsWith(".investigation.sqlite"))).toEqual([]);
    expect(left.filter((n) => n.endsWith(".json"))).toEqual([]);
  });

  it("the error names the damaged file", async () => {
    const { mgr, stateDir } = await setup();
    await writeFile(join(stateDir, "comments.json"), "{not json");
    await expect(mgr.createBackup("c1", "scheduled", "2026-07-01T00:00:00.000Z")).rejects.toThrow(
      /comments\.json is not valid JSON/,
    );
  });

  it("an unreadable tags.json leaves no database copy behind either", async () => {
    const eio = Object.assign(new Error("EIO: i/o error"), { code: "EIO" });
    const { mgr, stateDir } = await setup({
      readFile: async (path, enc) => {
        if (path.endsWith("tags.json")) throw eio;
        return readFile(path, enc);
      },
    });
    await writeFile(join(stateDir, "tags.json"), "[]");
    await expect(mgr.createBackup("c1", "scheduled", "2026-07-01T00:00:00.000Z")).rejects.toThrow(/EIO/);
    expect((await backupEntries(mgr)).filter((n) => n.includes(".investigation.sqlite"))).toEqual([]);
  });

  it("a failure after the manifest is written keeps the backup and its database copy", async () => {
    const { mgr } = await setup({
      readdir: async () => {
        throw Object.assign(new Error("EACCES: denied"), { code: "EACCES" });
      },
    });
    await expect(mgr.createBackup("c1", "scheduled", "2026-07-01T00:00:00.000Z")).rejects.toThrow(/EACCES/);
    expect(await backupEntries(mgr)).toEqual([
      "2026-07-01T00-00-00-000Z_scheduled.investigation.sqlite",
      "2026-07-01T00-00-00-000Z_scheduled.json",
    ]);
  });
});

describe("the orphan sweep in pruneBackups (#3179)", () => {
  it("removes a database copy with no manifest and a crashed snapshot temp, and keeps a real backup", async () => {
    const { mgr } = await setup();
    const good = await mgr.createBackup("c1", "scheduled", "2026-07-02T00:00:00.000Z");
    const dir = mgr.backupDir("c1");
    await writeFile(join(dir, "2026-07-01T00-00-00-000Z_scheduled.investigation.sqlite"), "orphan");
    await writeFile(
      join(
        dir,
        "2026-07-01T00-00-00-000Z_scheduled.investigation.sqlite.snapshot-0f1e2d3c-aaaa-4bbb-8ccc-123456789abc",
      ),
      "temp",
    );
    const result = await mgr.pruneBackups("c1");
    expect(result.orphansRemoved).toBe(2);
    expect(await backupEntries(mgr)).toEqual([
      "2026-07-02T00-00-00-000Z_scheduled.investigation.sqlite",
      good.filename,
    ]);
    expect((await mgr.listBackups("c1")).map((b) => b.filename)).toEqual([good.filename]);
  });

  it("never touches a database copy whose manifest exists, even an unparsable one", async () => {
    const { mgr } = await setup();
    const dir = mgr.backupDir("c1");
    await mgr.createBackup("c1", "scheduled", "2026-07-02T00:00:00.000Z");
    await writeFile(join(dir, "2026-07-01T00-00-00-000Z_scheduled.json"), "{broken");
    await writeFile(join(dir, "2026-07-01T00-00-00-000Z_scheduled.investigation.sqlite"), "kept");
    const result = await mgr.pruneBackups("c1");
    expect(result.orphansRemoved).toBe(0);
    expect(await backupEntries(mgr)).toContain("2026-07-01T00-00-00-000Z_scheduled.investigation.sqlite");
  });

  it("does not sweep the database copy of a backup still being built", async () => {
    let releaseGate!: () => void;
    const gate = new Promise<void>((r) => (releaseGate = r));
    let reachedGate!: () => void;
    const reached = new Promise<void>((r) => (reachedGate = r));
    let gated = false;
    const { cases, mgr } = await setup({
      readFile: async (path, enc) => {
        if (!gated && path.startsWith(cases.stateDir("c1")) && !path.includes("backups")) {
          gated = true;
          reachedGate();
          await gate;
        }
        return readFile(path, enc);
      },
    });
    const pending = mgr.createBackup("c1", "scheduled", "2026-07-01T00:00:00.000Z");
    await reached; // the database copy is on disk, the manifest is not
    // A second manager shares the in-flight guard: two instances must not sweep each other.
    const other = new BackupManager(cases, CFG);
    const swept = await other.pruneBackups("c1");
    expect(swept.orphansRemoved).toBe(0);
    releaseGate();
    const info = await pending;
    expect(await backupEntries(mgr)).toEqual([
      "2026-07-01T00-00-00-000Z_scheduled.investigation.sqlite",
      info.filename,
    ]);
    expect((await mgr.listBackups("c1")).map((b) => b.filename)).toEqual([info.filename]);
  });
});

// #3254: the sweep worked from one folder listing. A backup that finished between that listing and
// the unlink looked like an orphan (copy listed, manifest not yet), was no longer in flight, and lost
// its database copy. Each candidate is now re-checked against the disk just before it is removed.
describe("the orphan sweep re-checks each copy just before removing it (#3254)", () => {
  it("keeps a database copy whose manifest appeared after the folder was listed", async () => {
    const stamp = "2026-07-01T00-00-00-000Z_manual";
    let stale = true;
    const { mgr } = await setup({
      readdir: async (path) => {
        const names = await readdir(path);
        if (!stale) return names;
        stale = false; // the sweep's listing was read before the manifest landed
        return names.filter((n) => n !== `${stamp}.json`);
      },
    });
    const dir = mgr.backupDir("c1");
    await mkdir(dir, { recursive: true });
    await writeFile(join(dir, `${stamp}.investigation.sqlite`), "copy");
    await writeFile(join(dir, `${stamp}.json`), "{}");
    const result = await mgr.pruneBackups("c1");
    expect(result.orphansRemoved).toBe(0);
    expect(await backupEntries(mgr)).toContain(`${stamp}.investigation.sqlite`);
  });
});
