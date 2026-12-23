/**
 * #3336 — the startup wiring hands the offline-collection import the case's real collector builds.
 * Built the way startServer builds the app (createRuntimeStores → buildAppOptions → createApp), with
 * a READY build recorded in the case's collector-build store: a returned zip named with that build's
 * -c<id> suffix and encrypted with its generated password imports without asking for a password.
 */
import { afterAll, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { createRuntimeStores } from "../../src/composition/runtimeStores.js";
import { buildAppOptions } from "../../src/composition/appWiring.js";
import { buildRuntimePipeline, createApp } from "../../src/server.js";
import {
  CollectorBuildStore,
  listCollectorBuildSecrets,
  type CollectorBuild,
} from "../../src/analysis/collectorBuildStore.js";
import { encryptedCollection, plainCollection } from "../helpers/offlineCollectionZip.js";
import { pollFor } from "../helpers/poll.js";

const BUILD_ID = "abcdef01-2345-4678-9abc-def012345678";
const roots: string[] = [];
const jobManagers: Array<{ ready(): Promise<void> }> = [];
const apps: Array<ReturnType<typeof createApp>> = [];

afterAll(async () => {
  await Promise.allSettled(jobManagers.map((jobs) => jobs.ready()));
  // Cancel the pending post-import check, as server shutdown does.
  for (const app of apps) app.locals.captureAnalysis?.dispose();
  // #4057: background work can still have the case database open for a moment, and Windows refuses
  // to unlink an open file (EBUSY) — retry. Every root is attempted even if one of them fails.
  await Promise.all(
    roots.map((r) => rm(r, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 })),
  );
});

async function makeApp() {
  const base = await mkdtemp(join(tmpdir(), "dfir-cbs-wiring-"));
  roots.push(base);
  const rt = createRuntimeStores({
    casesRoot: join(base, "cases"),
    host: "127.0.0.1",
    port: 0,
    logDir: join(base, "logs"),
  });
  jobManagers.push(rt.jobManager);
  await rt.store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const options = buildAppOptions(rt, {} as Parameters<typeof buildAppOptions>[1]);
  // The startup options lack the analysis pipeline startServer adds, so the import gets one here;
  // everything else — the collector routes that register the build store, and collectorBuildSecrets
  // itself — is exactly what buildAppOptions produced.
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore: rt.stateStore,
    store: rt.store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(rt.store, { ...options, pipeline });
  apps.push(app);
  return { app, rt, options };
}

function readyBuild(): CollectorBuild {
  return {
    buildId: BUILD_ID,
    bundleId: "best-practice",
    bundleName: "Best Practice",
    os: "windows",
    arch: "amd64",
    collectorOs: "Windows",
    artifacts: ["Windows.System.Pslist"],
    superTimelineOnly: false,
    encryption: "auto",
    format: "jsonl",
    outputFileTemplate: "Collection-%Hostname%-%TIMESTAMP%-cabcdef01",
    filtersNotApplied: [],
    osExcludedArtifacts: [],
    serverSetId: "default",
    state: "ready",
    fileName: "Collector.exe",
    size: 1,
    sha256: "0".repeat(64),
    createdAt: "2026-12-01T00:00:00Z",
    createdBy: "analyst",
  };
}

describe("collectorBuildSecrets wiring (#3336)", () => {
  it("startup options carry the collector-build store's secrets", async () => {
    const { options } = await makeApp();
    expect(options.collectorBuildSecrets).toBe(listCollectorBuildSecrets);
  });

  it("a zip with a build's -c<id> suffix and its generated password imports without asking", async () => {
    const { app, rt } = await makeApp();
    await new CollectorBuildStore(rt.store).create("c1", readyBuild(), "pw-auto");
    const res = await request(app)
      .post(
        `/cases/c1/import-upload?filename=${encodeURIComponent("Collection-HOST-A-20261201-cabcdef01.zip")}`,
      )
      .set("content-type", "application/octet-stream")
      .send(encryptedCollection(plainCollection(), "pw-auto"));
    expect(res.status).toBe(202);
    expect(res.body.needsPassword).toBeUndefined();
    // The import runs on after the 202: let it finish before teardown removes the case under it.
    await pollFor(
      () => "the import job to settle",
      async () => {
        const jobs = rt.jobManager.list("c1");
        return jobs.length > 0 && jobs.every((j) => j.status !== "queued" && j.status !== "running")
          ? true
          : undefined;
      },
    );
  });

  it("without the build the same zip asks for its password", async () => {
    const { app } = await makeApp();
    const res = await request(app)
      .post(
        `/cases/c1/import-upload?filename=${encodeURIComponent("Collection-HOST-A-20261201-cabcdef01.zip")}`,
      )
      .set("content-type", "application/octet-stream")
      .send(encryptedCollection(plainCollection(), "pw-auto"));
    expect(res.status).toBe(422);
    expect(res.body.needsPassword).toBe(true);
  });
});
