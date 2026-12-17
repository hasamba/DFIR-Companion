import { describe, expect, it } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { IMPORT_FILE_HEAD_BYTES } from "../../src/routes/importFileHead.js";

// #3731: Import-from-path sniffs a bounded head. A head that reads as an Azure configuration snapshot
// is confirmed on the whole file: a pure snapshot is refused with the skip sentence, and a file whose
// later rows are not resources is never refused from its head. Synthetic ids only.

const SUB = "/subscriptions/00000000-0000-0000-0000-000000000000";
const SKIP = "Skipped: Azure configuration snapshot (network security groups), not an activity log.";
const nsg = (i: number) => ({
  id: `${SUB}/resourceGroups/rg-example/providers/Microsoft.Network/networkSecurityGroups/nsg-${i}`,
  name: `nsg-${i}`,
  type: "Microsoft.Network/networkSecurityGroups",
  location: "westeurope",
  properties: { securityRules: [], provisioningState: "Succeeded" },
});

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-import-azsnap-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, { pipeline, stateStore, importMetaStore: new ImportMetaStore(store) });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, root };
}

const rowsOver = (n: number) => Array.from({ length: n }, (_, i) => nsg(i));
const count = Math.ceil((2 * IMPORT_FILE_HEAD_BYTES) / JSON.stringify(nsg(0)).length) + 1;

describe("POST /cases/:id/import-file — Azure configuration snapshots (#3731)", () => {
  it("refuses a small snapshot with the skip sentence", async () => {
    const { app, root } = await makeApp();
    const path = join(root, "nsgs.json");
    await writeFile(path, JSON.stringify({ value: rowsOver(3) }), "utf8");
    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: SKIP, refused: true });
  });

  it("refuses a snapshot larger than the head once the whole file confirms it", async () => {
    const { app, root } = await makeApp();
    const path = join(root, "nsgs.json");
    await writeFile(path, JSON.stringify(rowsOver(count)), "utf8");
    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: SKIP, refused: true });
  });

  it("never refuses as a snapshot a file whose rows past the head are not resources", async () => {
    const { app, root } = await makeApp();
    const path = join(root, "mixed.json");
    const late = { ...nsg(99999), eventTimestamp: "2026-11-01T12:00:00Z" };
    await writeFile(path, JSON.stringify([...rowsOver(count), late]), "utf8");
    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.body.error ?? "").not.toBe(SKIP);
  });
});
