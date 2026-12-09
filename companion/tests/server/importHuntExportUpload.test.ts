/**
 * #3424 — a Velociraptor HUNT export zip sent to the dashboard's upload (POST import-upload). Hunt
 * exports import through the drop folder (#2714), so the upload queues the zip there instead of
 * answering 400 — which sent it to the unrelated "configure SO-CRATES" raw-evidence banner.
 */
import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { buildZip, expectedRowKeys, huntTree } from "../helpers/huntExportFixture.js";
import { listFiles, makeHarness } from "../helpers/dropHuntHarness.js";

afterEach(() => {
  delete process.env.DFIR_DROP_ENABLED;
});

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-hunt-upload-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const app = createApp(store, { pipeline, stateStore, jobManager: new JobManager() });
  return { app, store };
}

const upload = (app: Parameters<typeof request>[0], name: string, body: Buffer) =>
  request(app)
    .post(`/cases/c1/import-upload?filename=${encodeURIComponent(name)}`)
    .set("content-type", "application/octet-stream")
    .send(body);

const dropFiles = async (store: CaseStore) =>
  (await readdir(join(store.caseDir("c1"), "drop")).catch(() => [] as string[])).filter(
    (f) => f !== "README.txt",
  );

describe("POST import-upload with a Velociraptor hunt export zip (#3424)", () => {
  it("queues the zip, byte for byte, in the case drop folder and answers 202", async () => {
    const { app, store } = await makeApp();
    const zip = await buildZip(huntTree("full", "H.TEST0001"));
    const res = await upload(app, "Threat Hunt Starter.zip", zip);
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ accepted: true, kind: "velociraptor-hunt-export" });
    expect(res.body.note).toMatch(/drop folder/);
    const files = await dropFiles(store);
    expect(files).toEqual([res.body.file]);
    expect(res.body.file).toMatch(/^Threat_Hunt_Starter.*\.zip$/);
    expect((await readFile(join(store.caseDir("c1"), "drop", files[0]))).equals(zip)).toBe(true);
  });

  it("the queued file, under its upload name, is imported by the drop sweep", async () => {
    const { app, store } = await makeApp();
    const res = await upload(app, "Threat Hunt Starter.zip", await buildZip(huntTree("perClientJson")));
    const queued = await readFile(join(store.caseDir("c1"), "drop", res.body.file));
    const h = await makeHarness();
    await writeFile(join(h.dropDir, res.body.file), queued);
    await h.sweep();
    await h.sweep();
    expect(h.rowKeys()).toEqual(expectedRowKeys("perClientJson"));
    expect(await listFiles(h.dropDir)).toContain(`_processed/${res.body.file}`);
  });

  it("a second upload of the same name never overwrites the first", async () => {
    const { app, store } = await makeApp();
    const zip = await buildZip(huntTree("perClientJson"));
    const a = await upload(app, "hunt.zip", zip);
    const b = await upload(app, "hunt.zip", zip);
    expect(a.status).toBe(202);
    expect(b.status).toBe(202);
    expect(a.body.file).not.toBe(b.body.file);
    expect([...(await dropFiles(store))].sort()).toEqual([a.body.file, b.body.file].sort());
  });

  it("names the reason when the drop folder is turned off", async () => {
    process.env.DFIR_DROP_ENABLED = "off";
    const { app, store } = await makeApp();
    const res = await upload(app, "hunt.zip", await buildZip(huntTree("full")));
    expect(res.status).toBe(422);
    expect(res.body.error).toMatch(/hunt export/i);
    expect(res.body.error).toMatch(/DFIR_DROP_ENABLED/);
    expect(res.body.offlineCollection).toBe(true); // the dashboard shows the error, not the tool banner
    expect(await dropFiles(store)).toEqual([]);
  });

  it("a zip that is neither a collection nor a hunt export still answers 400", async () => {
    const { app, store } = await makeApp();
    const res = await upload(app, "other.zip", await buildZip({ "notes/readme.txt": "hello" }));
    expect(res.status).toBe(400);
    expect(res.body.offlineCollection).toBeUndefined();
    expect(await dropFiles(store)).toEqual([]);
  });
});

describe("tryQueueHuntExport — custody (#3424)", () => {
  it("refuses with 409 when the copy does not hash to the receipted SHA-256, and queues nothing", async () => {
    const { tryQueueHuntExport } = await import("../../src/composition/huntZipUpload.js");
    const { open } = await import("node:fs/promises");
    const root = await mkdtemp(join(tmpdir(), "dfir-hunt-custody-"));
    const store = new CaseStore(join(root, "cases"));
    await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const zipPath = join(root, "hunt.zip");
    await writeFile(zipPath, await buildZip(huntTree("full")));
    const handle = await open(zipPath, "r");
    let status = 0;
    const res = { status: (s: number) => ((status = s), { json: () => undefined }) };
    try {
      const ctx = { store, recordImportFailure: () => {}, serverLogger: { info: () => {} } };
      const input = {
        ...{ caseId: "c1", handle, originalName: "hunt.zip", minSeverity: undefined, via: "uploaded" },
        ...{ save: async () => null, receiptedSha256: "0".repeat(64) },
      };
      const answered = await tryQueueHuntExport(ctx as never, res as never, input, true);
      expect(answered).toBe(true);
    } finally {
      await handle.close();
    }
    expect(status).toBe(409);
    expect(await dropFiles(store)).toEqual([]);
  });
});
