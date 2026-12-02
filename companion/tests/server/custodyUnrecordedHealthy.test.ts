import { describe, it, expect } from "vitest";
import { mkdtemp, readdir, utimes } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import sharp from "sharp";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { _resetDedupCache } from "../../src/ingest/captureIngest.js";
import { createApp } from "../../src/server.js";

// #3182: the unrecorded-file check must stay silent on a healthy case. Every file is aged past the
// grace window first, so a store path that writes evidence without a custody entry would show here.

async function ageEvidence(store: CaseStore, caseId: string): Promise<number> {
  const old = new Date(Date.now() - 6 * 60 * 60 * 1000);
  let n = 0;
  for (const dir of [store.importsDir(caseId), store.screenshotsDir(caseId)]) {
    for (const name of await readdir(dir)) {
      await utimes(join(dir, name), old, old);
      n++;
    }
  }
  return n;
}

describe("a healthy case lists no unrecorded files (#3182)", () => {
  it("stays clean after a seeded demo case, an extension capture and a stored import", async () => {
    _resetDedupCache();
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-unrecorded-healthy-")));
    const app = createApp(store, {
      stateStore: new StateStore(store),
      custodyStore: new CustodyStore(store),
    });
    expect((await request(app).post("/cases/seed-demo").send({})).status).toBe(201);
    await store.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
    const image = await sharp({
      create: { width: 8, height: 8, channels: 3, background: { r: 4, g: 5, b: 6 } },
    })
      .png()
      .toBuffer();
    const capture = await request(app)
      .post("/captures")
      .send({
        caseId: "c1",
        timestamp: "2026-05-28T10:00:00.000Z",
        url: "https://example.test/hunts",
        tabTitle: "Hunts",
        triggerType: "navigation",
        imageBase64: image.toString("base64"),
      });
    expect(capture.status).toBe(201);
    await store.saveImport("c1", "0001_extra.csv", "ts,message\n2026-01-01T00:00:00Z,hello\n");

    expect(await ageEvidence(store, "demo")).toBeGreaterThan(5);
    expect(await ageEvidence(store, "c1")).toBe(2);
    for (const caseId of ["demo", "c1"]) {
      const res = await request(app).get(`/cases/${caseId}/custody/verify`);
      expect(res.body, caseId).toEqual({ ok: true, mismatches: [], chainBreaks: [] });
    }
  });
});
