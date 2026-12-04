/**
 * #3336 — a Velociraptor offline collection zip sent to the dashboard's upload (POST import-upload),
 * end to end through createApp: the real Velociraptor row mapping and settle. The password travels
 * only in the X-Collection-Password header; a collection with no host asks for one.
 */
import { describe, expect, it } from "vitest";
import { mkdir, mkdtemp, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import type { CollectorBuildSecret } from "../../src/analysis/ingest/collectorBuildMatch.js";
import { WRONG_PASSWORD } from "../../src/composition/offlineCollectionOpen.js";
import { encryptedCollection, plainCollection } from "../helpers/offlineCollectionZip.js";

async function makeApp(builds: CollectorBuildSecret[] = []) {
  const root = await mkdtemp(join(tmpdir(), "dfir-offline-upload-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const jobManager = new JobManager();
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const app = createApp(store, {
    pipeline,
    stateStore,
    jobManager,
    collectorBuildSecrets: async () => builds,
  });
  return { app, store, stateStore, jobManager };
}

const upload = (
  app: Parameters<typeof request>[0],
  name: string,
  body: Buffer,
  headers: Record<string, string> = {},
) => {
  let r = request(app)
    .post(`/cases/c1/import-upload?filename=${encodeURIComponent(name)}`)
    .set("content-type", "application/octet-stream");
  for (const [k, v] of Object.entries(headers)) r = r.set(k, v);
  return r.send(body);
};

async function waitFor<T>(fn: () => Promise<T | null | undefined>, ms = 15000): Promise<T> {
  const until = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > until) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 50));
  }
}

const pslistRows = (stateStore: StateStore) => async () => {
  const s = await stateStore.load("c1");
  const hits = s.forensicTimeline.filter((e) => /powershell|cmd\.exe/i.test(e.description));
  return hits.length ? s : null;
};

describe("POST import-upload with an offline collection zip", () => {
  it("imports a plain collection with the host from its metadata", async () => {
    const { app, stateStore } = await makeApp();
    const res = await upload(app, "Collection-HOST-A.zip", plainCollection());
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ kind: "velociraptor-offline-collection", host: "HOST-A.example.com" });
    expect(res.body.note).toBe("Could not confirm which collector made this zip");
    const s = await waitFor(pslistRows(stateStore));
    expect(s.forensicTimeline.some((e) => /HOST-A/i.test(String(e.asset ?? "")))).toBe(true);
  });

  it("asks for the host when the collection names none, and takes the analyst's answer", async () => {
    const { app } = await makeApp();
    const asked = await upload(app, "c.zip", plainCollection({ host: null }));
    expect(asked.status).toBe(422);
    expect(asked.body).toMatchObject({ needsHost: true, offlineCollection: true });
    const res = await request(app)
      .post("/cases/c1/import-upload?filename=c.zip&assetHost=HOST-B")
      .set("content-type", "application/octet-stream")
      .send(plainCollection({ host: null }));
    expect(res.status).toBe(202);
    expect(res.body.host).toBe("HOST-B");
  });

  it("encrypted: asks for the password, refuses a wrong one, imports with the right one", async () => {
    const { app, store, stateStore } = await makeApp();
    const zip = encryptedCollection(plainCollection(), "pw-typed");
    const asked = await upload(app, "Collection-HOST-A.zip", zip);
    expect(asked.status).toBe(422);
    expect(asked.body.needsPassword).toBe(true);
    const wrong = await upload(app, "Collection-HOST-A.zip", zip, { "x-collection-password": "nope" });
    expect(wrong.status).toBe(422);
    expect(wrong.body.error).toBe(WRONG_PASSWORD);
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
    expect(await readdir(store.importsDir("c1")).catch(() => [])).toEqual([]); // nothing stored yet
    const ok = await upload(app, "Collection-HOST-A.zip", zip, { "x-collection-password": "pw-typed" });
    expect(ok.status).toBe(202);
    await waitFor(pslistRows(stateStore));
  });

  it("encrypted: a build password opens it without asking", async () => {
    const build: CollectorBuildSecret = {
      buildId: "abcdef0123456789",
      password: "auto-pw",
      artifacts: ["Windows.System.Pslist"],
      superTimelineOnly: false,
      bundleId: "b",
    };
    const { app, stateStore } = await makeApp([build]);
    const res = await upload(
      app,
      "Collection-HOST-A-cabcdef01.zip",
      encryptedCollection(plainCollection(), "auto-pw"),
    );
    expect(res.status).toBe(202);
    await waitFor(pslistRows(stateStore));
  });
});

describe("drop/_encrypted: the analyst types the password of a parked collection", () => {
  it("lists it, refuses a wrong password (422, stays parked), imports with the right one", async () => {
    const { app, store, stateStore } = await makeApp();
    const parked = join(store.caseDir("c1"), "drop", "_encrypted");
    await mkdir(parked, { recursive: true });
    await writeFile(
      join(parked, "Collection-HOST-A.zip"),
      encryptedCollection(plainCollection(), "pw-typed"),
    );
    const list = await request(app).get("/cases/c1/drop/encrypted");
    expect(list.body.files.map((f: { rel: string }) => f.rel)).toEqual(["_encrypted/Collection-HOST-A.zip"]);
    const rel = "_encrypted/Collection-HOST-A.zip";
    const unlock = (body: object) => request(app).post("/cases/c1/drop/encrypted/unlock").send(body);
    const wrong = await unlock({ rel, password: "nope" });
    expect(wrong.status).toBe(422);
    expect(wrong.body).toEqual({ error: WRONG_PASSWORD, needsPassword: true });
    expect((await unlock({ rel: "../x.zip", password: "a" })).status).toBe(400);
    const ok = await unlock({ rel, password: "pw-typed" });
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ ok: true, movedTo: "_processed/Collection-HOST-A.zip" });
    expect(JSON.stringify(ok.body)).not.toContain("pw-typed");
    await waitFor(pslistRows(stateStore));
    expect((await request(app).get("/cases/c1/drop/encrypted")).body.files).toEqual([]);
  });
});
