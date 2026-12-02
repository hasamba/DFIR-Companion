import { describe, expect, it } from "vitest";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { ENCODED_ORIGINALS, sha256 } from "../helpers/encodedTextFixtures.js";

// #3223 — the dashboard now sends every data file to /import-upload as its bytes. A BOM or UTF-16
// original must come out with a `received` entry whose size and SHA-256 are the original's, a
// stored copy that is byte-identical, and the same parse the text route gave.

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-import-upload-enc-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const importMetaStore = new ImportMetaStore(store);
  const custodyStore = new CustodyStore(store);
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
    importMetaStore,
    jobManager: new JobManager(),
    custodyStore,
  });
  return { app, store, custodyStore };
}

describe("POST /cases/:id/import-upload keeps the original bytes of an encoded text file (#3223)", () => {
  for (const { label, bytes } of ENCODED_ORIGINALS) {
    it(`hashes and stores a ${label} Hayabusa CSV as the original bytes`, async () => {
      const { app, store, custodyStore } = await makeApp();
      const res = await request(app)
        .post("/cases/c1/import-upload?filename=hayabusa.csv")
        .set("content-type", "application/octet-stream")
        .send(bytes);
      expect(res.status, JSON.stringify(res.body)).toBe(202);
      expect(res.body.kind).toBe("hayabusa");

      const received = (await custodyStore.load("c1")).find(
        (e) => e.event === "received" && e.trigger === "import-upload",
      );
      expect(received?.bytes).toBe(bytes.length);
      expect(received?.sha256).toBe(sha256(bytes));

      const stored = await readFile(join(store.importsDir("c1"), res.body.file));
      expect(stored.equals(bytes)).toBe(true);
    });
  }
});
