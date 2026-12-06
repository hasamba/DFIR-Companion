/**
 * #3336 review finding D: a build is published "ready" only with verified custody. Finalization
 * streams the exact upload, hashes it, compares it with the server's Repacked size and SHA-256, and
 * only then writes the activity entry and the custody record — each once per build id, even when a
 * restart makes finalization run again — and only after both are durable does the build read ready.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import request from "supertest";
import { ActivityLogStore, type NewActivityEntry } from "../../src/analysis/activityLog.js";
import { COLLECTOR_BUILDS_FILE, isBuildActive } from "../../src/analysis/collectorBuildStore.js";
import { collectorJobTiming } from "../../src/routes/veloCollectorJob.js";
import { makeApp, makeFake, saveBundle, waitFor } from "../helpers/veloCollectorHarness.js";
import { pollBudget, pollFor } from "../helpers/poll.js";

const saved = { ...collectorJobTiming };
beforeEach(() => {
  collectorJobTiming.pollMs = 5;
});
afterEach(() => {
  Object.assign(collectorJobTiming, saved);
});

async function startBuild(app: Parameters<typeof request>[0]): Promise<string> {
  const id = await saveBundle(app, "none");
  const post = await request(app)
    .post(`/cases/c1/velociraptor/bundles/${id}/collector`)
    .send({ arch: "amd64" });
  expect(post.status).toBe(202);
  return post.body.buildId as string;
}

const countBuildRecords = async (
  h: Awaited<ReturnType<typeof makeApp>>,
): Promise<{ activity: number; custody: number }> => ({
  activity: (await h.activityLogStore.load("c1")).filter((e) => e.action === "collector-build").length,
  custody: (await h.custodyStore.load("c1")).filter((r) => r.trigger === "collector-build").length,
});

describe("a collector build is ready only with verified, recorded custody (finding D)", () => {
  it("streams the exact upload at finalization before it reads ready", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const buildId = await startBuild(h.app);
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, buildId, "ready");
    const reads = fake.calls.filter((c) => c.program.includes("read_file(")).length;
    expect(reads).toBeGreaterThan(0); // the 3000-byte fake is one 2 MiB chunk
    expect(await countBuildRecords(h)).toEqual({ activity: 1, custody: 1 });
  });

  it("bytes that do not match the Repacked size + SHA-256 fail the build and record nothing", async () => {
    const fake = makeFake();
    fake.repacked = { size: 3000, sha256: createHash("sha256").update("something else").digest("hex") };
    const h = await makeApp(fake);
    const buildId = await startBuild(h.app);
    fake.flowState.value = "FINISHED";
    const failed = await waitFor(h.app, buildId, "failed");
    expect(String(failed.error)).toMatch(/does not match/);
    expect(await countBuildRecords(h)).toEqual({ activity: 0, custody: 0 });
  });

  it("an activity log that cannot be written fails the build with the reason; it is never ready", async () => {
    class BrokenLog extends ActivityLogStore {
      override async add(caseId: string, input: NewActivityEntry) {
        if (input.action === "collector-build") throw new Error("disk full");
        return super.add(caseId, input);
      }
    }
    const fake = makeFake();
    const h = await makeApp(fake, { activityLogStore: (store) => new BrokenLog(store) });
    const buildId = await startBuild(h.app);
    fake.flowState.value = "FINISHED";
    const failed = await waitFor(h.app, buildId, "failed");
    expect(String(failed.error)).toMatch(/activity log.*disk full/);
    expect(await countBuildRecords(h)).toEqual({ activity: 0, custody: 0 });
  });

  it("a build left finalizing by a restart finishes on the next read, recording each record once", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const buildId = await startBuild(h.app);
    fake.flowState.value = "FINISHED";
    await waitFor(h.app, buildId, "ready");
    expect(await countBuildRecords(h)).toEqual({ activity: 1, custody: 1 });

    // The process stopped after both records were written but before "ready" was stored.
    const file = join(h.store.stateDir("c1"), COLLECTOR_BUILDS_FILE);
    const all = JSON.parse(await readFile(file, "utf8")) as Record<string, unknown>[];
    await writeFile(
      file,
      JSON.stringify(
        all.map((b) => (b.buildId === buildId ? { ...b, state: "finalizing", recorded: false } : b)),
      ),
    );
    await waitFor(h.app, buildId, "ready");
    expect(await countBuildRecords(h)).toEqual({ activity: 1, custody: 1 });
  });

  it("a restart before any record was written resumes and writes them", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const buildId = await startBuild(h.app);
    const del = await request(h.app).delete(`/cases/c1/velociraptor/collector-builds/${buildId}`); // stop the driver
    expect(del.status).toBe(200);
    expect(del.body.state).toBe("cancelled");
    // #3382: the cancelled driver exits on its NEXT poll. Rewriting the file before then races it: a
    // read that lands mid-write throws, and the driver's catch fails the rewritten build. Wait it out.
    await pollFor("the cancelled driver to stop", async () => (isBuildActive(buildId) ? undefined : true), {
      timeoutMs: pollBudget(5000),
    });
    const file = join(h.store.stateDir("c1"), COLLECTOR_BUILDS_FILE);
    const all = JSON.parse(await readFile(file, "utf8")) as Record<string, unknown>[];
    const payloadSha = createHash("sha256").update(fake.payload).digest("hex");
    await writeFile(
      file,
      JSON.stringify(
        all.map((b) =>
          b.buildId === buildId
            ? {
                ...b,
                state: "finalizing",
                fileName: "Collector_velociraptor-windows-amd64.exe",
                uploadPath:
                  "/clients/server/collections/F.BUILD1/uploads/scope/Collector_velociraptor-windows-amd64.exe",
                size: fake.payload.length,
                sha256: payloadSha,
                finishedAt: undefined,
              }
            : b,
        ),
      ),
    );
    const ready = await waitFor(h.app, buildId, "ready");
    expect(ready.sha256).toBe(payloadSha);
    expect(await countBuildRecords(h)).toEqual({ activity: 1, custody: 1 });
  });

  it("a build the server failed keeps the server's reason (not 'Interrupted')", async () => {
    const fake = makeFake();
    const h = await makeApp(fake);
    const buildId = await startBuild(h.app);
    fake.flowState.value = "ERROR";
    const failed = await waitFor(h.app, buildId, "failed");
    expect(String(failed.error)).toMatch(/The server failed to build the collector/);
  });
});
