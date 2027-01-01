import { describe, expect, it } from "vitest";
import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import {
  COLLECTOR_BUILDS_FILE,
  COLLECTOR_SECRETS_FILE,
  CollectorBuildStore,
  INTERRUPTED_ERROR,
  listCollectorBuildSecrets,
  markBuildActive,
  markBuildInactive,
  registerCollectorBuildStore,
  type CollectorBuild,
} from "../../src/analysis/collectorBuildStore.js";

// #3336: the per-case build records and the import's password contract.

function build(id: string, over: Partial<CollectorBuild> = {}): CollectorBuild {
  return {
    buildId: id,
    bundleId: "bp",
    bundleName: "Best Practice",
    os: "windows",
    arch: "amd64",
    collectorOs: "Windows",
    artifacts: ["Windows.A"],
    superTimelineOnly: true,
    encryption: "auto",
    format: "jsonl",
    outputFileTemplate: `Collection-x-c${id}`,
    filtersNotApplied: [],
    osExcludedArtifacts: [],
    serverSetId: "s",
    state: "building",
    createdAt: "2026-12-01T00:00:00Z",
    createdBy: "analyst",
    ...over,
  };
}

async function fresh() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-cbs-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { cases: store, builds: new CollectorBuildStore(store) };
}

describe("CollectorBuildStore", () => {
  it("does not call a build interrupted when it ends while the list is read (#4443)", async () => {
    const { builds } = await fresh();
    markBuildActive("a");
    await builds.create("c1", build("a"));
    // Hold the list between its read and its verdict until the build has ended, or cannot end yet.
    const store = builds as unknown as { rawList(caseId: string): Promise<CollectorBuild[]> };
    const rawList = store.rawList.bind(builds);
    let ended: Promise<void> | undefined;
    store.rawList = async (caseId) => {
      const read = await rawList(caseId);
      if (ended) return read;
      ended = builds.update("c1", "a", (b) => ({ ...b, state: "ready" })).then(() => markBuildInactive("a"));
      await Promise.race([ended, new Promise((r) => setTimeout(r, 200))]);
      return read;
    };
    expect((await builds.list("c1"))[0]).toMatchObject({ buildId: "a", state: "building" });
    await ended;
    expect((await builds.list("c1"))[0]).toMatchObject({ buildId: "a", state: "ready" });
  });

  it("returns only READY builds to the import, the password only for auto builds", async () => {
    const { builds } = await fresh();
    markBuildActive("a");
    await builds.create("c1", build("a"), "auto-pw-1");
    await builds.create("c1", build("b", { state: "ready", encryption: "analyst" }));
    await builds.create("c1", build("c", { state: "ready" }), "auto-pw-3");
    await builds.create("c1", build("d", { state: "failed" }), "auto-pw-4");
    registerCollectorBuildStore(builds);
    try {
      const got = await listCollectorBuildSecrets("c1");
      expect(got.map((s) => s.buildId).sort()).toEqual(["b", "c"]);
      expect(got.find((s) => s.buildId === "b")?.password).toBeUndefined();
      expect(got.find((s) => s.buildId === "c")).toEqual({
        buildId: "c",
        password: "auto-pw-3",
        artifacts: ["Windows.A"],
        superTimelineOnly: true,
        bundleId: "bp",
      });
      expect(await listCollectorBuildSecrets("other-case")).toEqual([]);
    } finally {
      registerCollectorBuildStore(undefined);
      markBuildInactive("a");
    }
  });

  it("the build records never hold a password", async () => {
    const { cases, builds } = await fresh();
    await builds.create("c1", build("a", { state: "ready" }), "auto-pw-secret");
    const text = await readFile(join(cases.stateDir("c1"), COLLECTOR_BUILDS_FILE), "utf8");
    expect(text).not.toContain("auto-pw-secret");
  });

  it.skipIf(process.platform === "win32")("writes the password file owner-only (#3358)", async () => {
    const { cases, builds } = await fresh();
    await builds.create("c1", build("a", { state: "ready" }), "auto-pw-secret");
    const st = await stat(join(cases.stateDir("c1"), COLLECTOR_SECRETS_FILE));
    expect(st.mode & 0o777).toBe(0o600);
  });

  it("a build left 'building' by a stopped process reads as failed: interrupted", async () => {
    const { builds } = await fresh();
    await builds.create("c1", build("z"));
    const b = await builds.get("c1", "z");
    expect(b?.state).toBe("failed");
    expect(b?.error).toBe(INTERRUPTED_ERROR);
    // and cannot be revived by a late finalizer
    const after = await builds.update("c1", "z", (cur) =>
      cur.state === "building" ? { ...cur, state: "ready" } : null,
    );
    expect(after?.state).toBe("failed");
  });

  it("drops the password of a build that fails, is cancelled or was never live", async () => {
    const { cases, builds } = await fresh();
    const file = () => readFile(join(cases.stateDir("c1"), "collector-build-secrets.json"), "utf8");
    markBuildActive("x");
    try {
      await builds.create("c1", build("x"), "pw-x");
      expect(await file()).toContain("pw-x");
      await builds.update("c1", "x", (b) => ({ ...b, state: "cancelled" }));
      expect(await file()).not.toContain("pw-x");
      await builds.create("c1", build("y", { state: "failed" }), "pw-y");
      expect(await file()).not.toContain("pw-y");
    } finally {
      markBuildInactive("x");
    }
  });

  it("no store registered → no secrets", async () => {
    registerCollectorBuildStore(undefined);
    expect(await listCollectorBuildSecrets("c1")).toEqual([]);
  });
});
