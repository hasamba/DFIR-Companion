// #4436: a run being recorded must never make the ledger unreadable to a reader, and an id that
// exists is still refused. The writer is held at a chosen step by a gate, so nothing here is timed.
import { describe, it, expect, beforeEach, vi } from "vitest";
import { mkdtemp, readFile, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type * as FsPromises from "node:fs/promises";

const hooks = vi.hoisted(() => ({
  beforeWrite: undefined as ((path: string) => Promise<void>) | undefined,
  beforeHead: undefined as (() => Promise<void>) | undefined,
  linkError: undefined as string | undefined,
  dirSyncError: undefined as string | undefined,
}));

const fail = (code: string) => Object.assign(new Error(`${code}: injected`), { code });

vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof FsPromises>();
  return {
    ...real,
    open: async (...args: Parameters<typeof real.open>) => {
      const [path, flags] = args;
      const handle = await real.open(...args);
      if (flags === "r" && hooks.dirSyncError) {
        const code = hooks.dirSyncError;
        handle.sync = async () => {
          throw fail(code);
        };
      }
      if (flags === "wx") {
        const write = handle.writeFile.bind(handle);
        handle.writeFile = async (...data: Parameters<typeof handle.writeFile>) => {
          await hooks.beforeWrite?.(String(path));
          return write(...data);
        };
      }
      return handle;
    },
    link: async (...args: Parameters<typeof real.link>) => {
      if (hooks.linkError) throw fail(hooks.linkError);
      return real.link(...args);
    },
    rename: async (...args: Parameters<typeof real.rename>) => {
      if (String(args[1]).endsWith("head.json")) await hooks.beforeHead?.();
      return real.rename(...args);
    },
  };
});

const { CaseStore } = await import("../../src/storage/caseStore.js");
const { AnalysisRunStore } = await import("../../src/analysis/analysisRunStore.js");
type Store = InstanceType<typeof AnalysisRunStore>;

const run = (id: string) => ({
  id,
  kind: "deterministic" as const,
  startedAt: "2026-07-31T10:00:00.000Z",
  finishedAt: "2026-07-31T10:00:01.000Z",
  versions: {},
  input: { artifacts: [], eventIds: [], entityIds: [] },
  output: { entityIds: [], hashes: [], claims: [] },
});

function gate() {
  let reached!: () => void;
  let release!: () => void;
  const atGate = new Promise<void>((r) => (reached = r));
  const open = new Promise<void>((r) => (release = r));
  const hold = async () => {
    reached();
    await open;
  };
  return { atGate, release, hold };
}

describe("AnalysisRunStore while a run is being recorded (#4436)", () => {
  let store: Store;
  let dir: string;

  beforeEach(async () => {
    hooks.beforeWrite = hooks.beforeHead = undefined;
    hooks.linkError = hooks.dirSyncError = undefined;
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-runs-race-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new AnalysisRunStore(cases, { appVersion: "0.33.0" });
    dir = join(cases.stateDir("c1"), "analysis-runs");
    await store.record("c1", run("run-1"));
  });

  const ids = async () => (await store.list("c1")).map((r) => r.id).sort();

  it("a half-written manifest is invisible to readers", async () => {
    const g = gate();
    hooks.beforeWrite = (path) => (path.includes("run-2") ? g.hold() : Promise.resolve());
    const writing = store.record("c1", run("run-2"));
    await g.atGate;
    const listed = await ids().catch((err: Error) => err.message);
    const one = await store.get("c1", "run-2").catch((err: Error) => err.message);
    g.release();
    await writing;
    expect(listed).toEqual(["run-1"]);
    expect(one).toBeNull();
    expect(await ids()).toEqual(["run-1", "run-2"]);
  });

  it("verify() waits for an append between the manifest and the head", async () => {
    const g = gate();
    hooks.beforeHead = g.hold;
    const writing = store.record("c1", run("run-2"));
    await g.atGate;
    const verifying = store.verify("c1");
    // Long enough for an unlocked verify() to have answered from the half-finished ledger.
    await Promise.race([verifying, new Promise((r) => setTimeout(r, 200))]);
    g.release();
    await writing;
    expect(await verifying).toMatchObject({ ok: true, manifests: 2, problems: [] });
  });

  it("still reports a manifest that is really corrupt", async () => {
    await writeFile(join(dir, "run-1.json"), "");
    const result = await store.verify("c1");
    expect(result.ok).toBe(false);
    expect(result.problems[0]).toMatch(/^ledger unreadable:/);
  });

  for (const linkError of [undefined, "EPERM", "EISDIR"]) {
    it(`refuses an existing id and leaves it untouched (hard link: ${linkError ?? "works"})`, async () => {
      hooks.linkError = linkError;
      await store.record("c1", run("run-2"));
      const before = await readFile(join(dir, "run-2.json"), "utf8");
      await expect(store.record("c1", run("run-2"))).rejects.toThrow("analysis run run-2 already exists");
      expect(await readFile(join(dir, "run-2.json"), "utf8")).toBe(before);
      expect((await readdir(dir)).filter((n) => n.endsWith(".tmp"))).toEqual([]);
      // The marker stays after a refused append, and the next one still chains correctly.
      await store.record("c1", run("run-3"));
      expect(await store.verify("c1")).toMatchObject({ ok: true, manifests: 3 });
    });
  }

  it("a folder sync that fails is reported, and the next append still chains correctly", async () => {
    hooks.dirSyncError = "EIO";
    await expect(store.record("c1", run("run-2"))).rejects.toThrow("EIO");
    hooks.dirSyncError = undefined;
    await store.record("c1", run("run-3"));
    expect(await store.verify("c1")).toMatchObject({ ok: true, manifests: 3 });
  });
});
