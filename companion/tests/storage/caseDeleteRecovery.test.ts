import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, mkdir, writeFile, rm, stat, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import {
  DELETING_DIRNAME,
  removeCaseFolder,
  finishInterruptedDeletes,
  findLegacyOrphanFolders,
} from "../../src/storage/caseDeleteRecovery.js";
import { setServerLogger } from "../../src/logging/serverLogger.js";
import { createConsoleLogger } from "../../src/logging/logger.js";

// #3784: a delete killed mid-rm used to leave a case folder with no case.json — invisible to the
// case list, refused by Delete, and never cleaned up. The delete now moves the folder into a
// tombstone first, and startup finishes any tombstone a crash left behind.

let root: string;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-delrec-"));
});

afterEach(async () => {
  setServerLogger(createConsoleLogger());
  await rm(root, { recursive: true, force: true });
});

async function caseWithFiles(store: CaseStore, caseId: string): Promise<void> {
  await store.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
  await writeFile(join(store.caseDir(caseId), "evidence.bin"), "x".repeat(100), "utf8");
}

const exists = (p: string) =>
  stat(p).then(
    () => true,
    () => false,
  );

describe("removeCaseFolder (#3784)", () => {
  it("leaves only a tombstone named for the case when the rm after the move fails", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "crash-1");
    const failingRm = vi.fn(async () => {
      throw new Error("killed");
    });
    await removeCaseFolder(root, "crash-1", store.caseDir("crash-1"), failingRm);
    expect(await exists(join(root, "crash-1"))).toBe(false);
    expect(await exists(join(root, DELETING_DIRNAME, "crash-1", "evidence.bin"))).toBe(true);
    // Gone from every reader, silently: no "damaged case.json" warning for the tombstone folder.
    const logger = createConsoleLogger();
    const warn = vi.spyOn(logger, "warn");
    setServerLogger(logger);
    const fresh = new CaseStore(root);
    expect(await fresh.getCaseMeta("crash-1")).toBeNull();
    expect((await fresh.listCases()).map((m) => m.caseId)).not.toContain("crash-1");
    expect(warn).not.toHaveBeenCalled();
  });

  it("replaces a stale tombstone of the same id", async () => {
    const store = new CaseStore(root);
    await mkdir(join(root, DELETING_DIRNAME, "again-1"), { recursive: true });
    await writeFile(join(root, DELETING_DIRNAME, "again-1", "old.bin"), "old", "utf8");
    await caseWithFiles(store, "again-1");
    await removeCaseFolder(root, "again-1", store.caseDir("again-1"));
    expect(await exists(join(root, DELETING_DIRNAME, "again-1"))).toBe(false);
    expect(await exists(join(root, "again-1"))).toBe(false);
  });
});

describe("CaseStore.deleteCaseFolder leaves no tombstone behind (#3784)", () => {
  it("removes the folder and the tombstone, and still runs afterDelete", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "del-ok");
    const afterDelete = vi.fn(async () => undefined);
    await store.deleteCaseFolder("del-ok", { afterDelete });
    expect(afterDelete).toHaveBeenCalledOnce();
    expect(await exists(join(root, "del-ok"))).toBe(false);
    expect(await exists(join(root, DELETING_DIRNAME, "del-ok"))).toBe(false);
  });

  it("deletes an archived case through the tombstone too", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "del-arch");
    await store.archiveCaseFolder("del-arch");
    await store.deleteCaseFolder("del-arch");
    expect(await exists(join(root, "_archived", "del-arch"))).toBe(false);
    expect(await exists(join(root, DELETING_DIRNAME, "del-arch"))).toBe(false);
  });
});

describe("finishInterruptedDeletes (#3784)", () => {
  it("removes a crashed delete's tombstone at startup and clears the state that outlived it", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "crash-2");
    await removeCaseFolder(root, "crash-2", store.caseDir("crash-2"), async () => {
      throw new Error("killed");
    });
    const fresh = new CaseStore(root);
    const cleanup = vi.fn(async () => undefined);
    const onError = vi.fn();
    expect(await finishInterruptedDeletes(fresh, cleanup, onError)).toBe(1);
    expect(await exists(join(root, DELETING_DIRNAME, "crash-2"))).toBe(false);
    expect(cleanup).toHaveBeenCalledWith("crash-2");
    expect(onError).not.toHaveBeenCalled();
    expect((await fresh.listCases()).map((m) => m.caseId)).not.toContain("crash-2");
  });

  it("does not clear the state of a live case that came back with the same id", async () => {
    const store = new CaseStore(root);
    await mkdir(join(root, DELETING_DIRNAME, "back-1"), { recursive: true });
    await caseWithFiles(store, "back-1");
    const cleanup = vi.fn(async () => undefined);
    expect(await finishInterruptedDeletes(store, cleanup, vi.fn())).toBe(1);
    expect(cleanup).not.toHaveBeenCalled();
    expect(await store.getCaseMeta("back-1")).not.toBeNull();
  });

  it("keeps going when one tombstone fails", async () => {
    const store = new CaseStore(root);
    await mkdir(join(root, DELETING_DIRNAME, "a-1"), { recursive: true });
    await mkdir(join(root, DELETING_DIRNAME, "b-1"), { recursive: true });
    const cleanup = vi.fn(async (id: string) => {
      if (id === "a-1") throw new Error("boom");
    });
    const onError = vi.fn();
    expect(await finishInterruptedDeletes(store, cleanup, onError)).toBe(1);
    expect(onError).toHaveBeenCalledWith("a-1", expect.any(Error));
    expect(cleanup).toHaveBeenCalledWith("b-1");
    expect(await readdir(join(root, DELETING_DIRNAME))).toEqual([".pending"]);
    expect(await readdir(join(root, DELETING_DIRNAME, ".pending"))).toEqual(["a-1"]);
  });

  it("returns 0 when there is no tombstone folder", async () => {
    expect(await finishInterruptedDeletes(new CaseStore(root), vi.fn(), vi.fn())).toBe(0);
  });
});

describe("findLegacyOrphanFolders (#3784)", () => {
  it("names a non-empty case-like folder with no case.json and leaves it on disk", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "live-1");
    await mkdir(join(root, "orphan-1"), { recursive: true });
    await writeFile(join(root, "orphan-1", "evidence.bin"), "x", "utf8");
    await mkdir(join(root, "_archived", "orphan-2"), { recursive: true });
    await writeFile(join(root, "_archived", "orphan-2", "evidence.bin"), "x", "utf8");
    await mkdir(join(root, "empty-1"), { recursive: true });
    await mkdir(join(root, "preflight"), { recursive: true });
    await writeFile(join(root, "preflight", "control.json"), "{}", "utf8");
    await mkdir(join(root, DELETING_DIRNAME, "t-1"), { recursive: true });
    const found = await findLegacyOrphanFolders(root);
    expect(found.sort()).toEqual([join(root, "_archived", "orphan-2"), join(root, "orphan-1")].sort());
    expect(await exists(join(root, "orphan-1", "evidence.bin"))).toBe(true);
  });
});

// Review of #3784: the tombstone must outlive the external cleanup (roles, jobs, links), or a kill
// between the tree removal and that cleanup leaves no marker and the stale state survives.
describe("the delete marker is removed last (review of #3784)", () => {
  it("keeps a marker when the process dies in afterDelete, and startup finishes the cleanup", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "kill-1");
    const afterDelete = vi.fn(async () => {
      throw new Error("killed");
    });
    await expect(store.deleteCaseFolder("kill-1", { afterDelete })).rejects.toThrow("killed");
    expect(await exists(join(root, "kill-1"))).toBe(false);
    expect(await exists(join(root, DELETING_DIRNAME, "kill-1"))).toBe(false);
    const fresh = new CaseStore(root);
    const cleanup = vi.fn(async () => undefined);
    expect(await finishInterruptedDeletes(fresh, cleanup, vi.fn())).toBe(1);
    expect(cleanup).toHaveBeenCalledWith("kill-1");
    expect(await finishInterruptedDeletes(fresh, cleanup, vi.fn())).toBe(0);
    expect(cleanup).toHaveBeenCalledOnce();
  });

  it("keeps the marker through afterDelete and removes it once afterDelete has run", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "kill-2");
    const marker = join(root, DELETING_DIRNAME, ".pending", "kill-2");
    const seen: boolean[] = [];
    await store.deleteCaseFolder("kill-2", { afterDelete: async () => void seen.push(await exists(marker)) });
    expect(seen).toEqual([true]);
    expect(await exists(marker)).toBe(false);
    const cleanup = vi.fn(async () => undefined);
    expect(await finishInterruptedDeletes(new CaseStore(root), cleanup, vi.fn())).toBe(0);
    expect(cleanup).not.toHaveBeenCalled();
  });

  it("leaves the marker when the startup cleanup fails, so the next start retries it", async () => {
    const store = new CaseStore(root);
    await caseWithFiles(store, "kill-3");
    await removeCaseFolder(root, "kill-3", store.caseDir("kill-3"));
    const failing = vi.fn(async () => {
      throw new Error("boom");
    });
    const onError = vi.fn();
    expect(await finishInterruptedDeletes(store, failing, onError)).toBe(0);
    expect(onError).toHaveBeenCalledWith("kill-3", expect.any(Error));
    const cleanup = vi.fn(async () => undefined);
    expect(await finishInterruptedDeletes(store, cleanup, vi.fn())).toBe(1);
    expect(cleanup).toHaveBeenCalledWith("kill-3");
  });
});
