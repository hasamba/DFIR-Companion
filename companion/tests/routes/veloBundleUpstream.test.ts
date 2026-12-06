import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import type { ArtifactBundle } from "../../src/analysis/artifactBundleStore.js";
import type { VeloHuntJob, VeloHuntStore } from "../../src/analysis/veloHuntStore.js";
import { prepareUpstreamRun, UpstreamPrepareError } from "../../src/routes/veloBundleUpstream.js";

const bundle = (over: Partial<ArtifactBundle> = {}): ArtifactBundle => ({
  id: "b",
  name: "B",
  description: "",
  builtIn: true,
  artifacts: ["LTH.AuthSSH"],
  ...over,
});

function fakeStore(job: Partial<VeloHuntJob>) {
  let stored = { huntId: "H.1", ...job } as VeloHuntJob;
  const store = {
    update: vi.fn(async (_case: string, _hunt: string, fn: (j: VeloHuntJob) => VeloHuntJob | null) => {
      stored = fn(stored) ?? stored;
      return stored;
    }),
  };
  return { store: store as unknown as VeloHuntStore, read: () => stored, update: store.update };
}

const noClient = {
  runProgram: async () => {
    throw new Error("must not be called");
  },
};

describe("prepareUpstreamRun", () => {
  it("passes a bundle without an upstream through: its own artifacts, no record, nothing after", async () => {
    const s = fakeStore({});
    const run = await prepareUpstreamRun(bundle({ artifacts: ["Linux.Sys.Pslist"] }), noClient, {
      veloHuntStore: s.store,
      logLine: () => {},
    });
    expect(run.artifacts).toEqual(["Linux.Sys.Pslist"]);
    expect(run.record).toBeUndefined();
    run.afterLaunch("c1", "H.1");
    expect(s.update).not.toHaveBeenCalled();
  });

  it("stops the run with a clear error when GitHub cannot be read", async () => {
    const fetchFn = (async () =>
      new Response("", { status: 503, statusText: "Service Unavailable" })) as typeof fetch;
    await expect(
      prepareUpstreamRun(bundle({ upstream: "lth-linux" }), noClient, {
        veloHuntStore: fakeStore({}).store,
        logLine: () => {},
        fetchFn,
      }),
    ).rejects.toBeInstanceOf(UpstreamPrepareError);
  });

  it("syncs before the launch and records the built notebooks on the job afterwards", async () => {
    const tag = Math.random().toString(36).slice(2);
    const files: Record<string, string> = {
      "artifacts/03-auth-ssh/LTH.AuthSSH.yaml": `name: LTH.AuthSSH\n# ${tag}\n`,
      "notebooks/03-auth.md": `# LTH - 03 - Auth\n\n## Cell 1 (markdown)\n\n${tag}\n`,
    };
    const sha = (t: string) => {
      const b = Buffer.from(t);
      return createHash("sha1").update(`blob ${b.length}\0`).update(b).digest("hex");
    };
    const commit = "e".repeat(40);
    const fetchFn = (async (u: string | URL) => {
      const url = String(u);
      if (url.endsWith("/commits/main")) return new Response(JSON.stringify({ sha: commit }));
      if (url.includes("/git/trees/"))
        return new Response(
          JSON.stringify({
            tree: Object.entries(files).map(([path, t]) => ({ path, type: "blob", sha: sha(t) })),
          }),
        );
      return new Response(files[url.split(`/${commit}/`)[1]]);
    }) as typeof fetch;
    const client = {
      runProgram: async (p: string) =>
        p.startsWith("SELECT name, raw")
          ? { rows: [], reason: "" }
          : p.startsWith("SELECT * FROM chain(")
            ? { rows: [{ Name: "LTH.AuthSSH", Ok: true }], reason: "" }
            : { rows: [{ NotebookId: "N.9", Cells: 1 }], reason: "" },
    };
    const s = fakeStore({});
    const lines: string[] = [];
    const run = await prepareUpstreamRun(bundle({ upstream: "lth-linux" }), client, {
      veloHuntStore: s.store,
      logLine: (l) => lines.push(l),
      fetchFn,
    });
    expect(run.artifacts).toEqual(["LTH.AuthSSH"]);
    expect(run.record).toMatchObject({ commit, added: 1, notebooks: { status: "building", total: 1 } });
    run.afterLaunch("c1", "H.1");
    await vi.waitFor(() => expect(s.read().upstream?.notebooks.status).toBe("built"));
    expect(s.read().upstream?.notebooks).toEqual({ status: "built", total: 1, created: 1, failed: [] });
    expect(lines.some((l) => l.includes("1/1 notebook(s) built"))).toBe(true);
  });
});
