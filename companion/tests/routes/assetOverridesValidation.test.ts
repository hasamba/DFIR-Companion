import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { createApp } from "../../src/server.js";

// #3795: the asset-override write routes accepted any string with no length cap, and the
// add-asset route accepted any `type` — an unknown type made the next load() fail schema
// validation and silently replaced every analyst edit in the case with empty overrides.

let app: ReturnType<typeof createApp>;
let store: AssetOverridesStore;
const BASE = "/cases/c1/asset-overrides";
const LONG = "a".repeat(100_000);

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-asset-ov-validation-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  store = new AssetOverridesStore(cases);
  app = createApp(cases, { stateStore: new StateStore(cases), assetOverridesStore: store });
});

describe("asset-override write routes validate their input (#3795)", () => {
  it("refuses an over-long link asset id and stores nothing", async () => {
    const res = await request(app).post(`${BASE}/links`).send({ asset: LONG, ioc: "ioc-1" });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/asset is longer than 512 characters/);
    const ov = await request(app).get(BASE);
    expect(ov.body.addedLinks).toEqual([]);
  });

  it("refuses an over-long link ioc id", async () => {
    const res = await request(app)
      .post(`${BASE}/links`)
      .send({ asset: "host:ws-042.corp.example", ioc: LONG });
    expect(res.status).toBe(400);
  });

  it("still adds a realistic link", async () => {
    const res = await request(app)
      .post(`${BASE}/links`)
      .send({ asset: "host:ws-042.corp.example", ioc: "ioc-sha256-1" });
    expect(res.status).toBe(201);
    expect(res.body.addedLinks).toEqual([{ asset: "host:ws-042.corp.example", ioc: "ioc-sha256-1" }]);
  });

  it("refuses an over-long id on link delete", async () => {
    const res = await request(app)
      .delete(`${BASE}/links`)
      .query({ asset: "a".repeat(600), ioc: "ioc-1" });
    expect(res.status).toBe(400);
  });

  it("refuses an unknown asset type and keeps earlier edits", async () => {
    await request(app).put(`${BASE}/assets/host:a`).send({ name: "Renamed" });
    const res = await request(app).post(`${BASE}/assets`).send({ name: "x", type: "bogus" });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/type must be one of host, account, service, other/);
    const ov = await request(app).get(BASE);
    expect(ov.body.renames).toEqual({ "host:a": "Renamed" });
    expect(ov.body.added).toEqual([]);
  });

  it("refuses an over-long manual asset name", async () => {
    const res = await request(app)
      .post(`${BASE}/assets`)
      .send({ name: "n".repeat(300) });
    expect(res.status).toBe(400);
  });

  it("defaults a missing type to host", async () => {
    const res = await request(app).post(`${BASE}/assets`).send({ name: "ws-042" });
    expect(res.status).toBe(201);
    expect(res.body.asset.type).toBe("host");
  });

  it("refuses an over-long rename but still clears with an empty name", async () => {
    const long = await request(app)
      .put(`${BASE}/assets/host:a`)
      .send({ name: "n".repeat(300) });
    expect(long.status).toBe(400);
    await request(app).put(`${BASE}/assets/host:a`).send({ name: "Renamed" });
    const cleared = await request(app).put(`${BASE}/assets/host:a`).send({ name: "" });
    expect(cleared.status).toBe(200);
    expect(cleared.body.renames).toEqual({});
  });

  it("refuses an over-long merge target", async () => {
    const res = await request(app).post(`${BASE}/assets/host:a/merge`).send({ into: LONG });
    expect(res.status).toBe(400);
    const ov = await request(app).get(BASE);
    expect(ov.body.merges).toEqual({});
  });

  it("refuses an over-long asset id in the path", async () => {
    const id = "a".repeat(600);
    for (const res of [
      await request(app).put(`${BASE}/assets/${id}`).send({ name: "x" }),
      await request(app).delete(`${BASE}/assets/${id}`),
      await request(app).post(`${BASE}/assets/${id}/restore`),
      await request(app).post(`${BASE}/assets/${id}/merge`).send({ into: "host:b" }),
      await request(app).post(`${BASE}/assets/${id}/unmerge`),
    ]) {
      expect(res.status).toBe(400);
    }
    const ov = await request(app).get(BASE);
    expect(ov.body.removed).toEqual([]);
    expect(ov.body.renames).toEqual({});
  });
});
