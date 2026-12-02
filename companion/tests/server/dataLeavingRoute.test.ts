import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { pollFor } from "../helpers/poll.js";

// #3235 end to end: a real import through the generic import route, the byte rows demoted to the
// super-timeline (Info), the counters surviving both stores, and the panel adding them up. Synthetic:
// 10.x internal, 198.51.100.x external.

const conn = (ts: number, orig: number, resp: number) =>
  JSON.stringify({
    ts,
    uid: `C${ts}`,
    "id.orig_h": "10.0.5.20",
    "id.resp_h": "198.51.100.7",
    "id.resp_p": 443,
    proto: "tcp",
    orig_bytes: orig,
    resp_bytes: resp,
  });
const CONN = [conn(1767261600, 3_000_000, 1000), conn(1767261900, 2_000_000, 500)].join("\n");
const INTERNAL = JSON.stringify({
  ts: 1767261700,
  uid: "Cint",
  "id.orig_h": "10.0.5.20",
  "id.resp_h": "10.0.9.9",
  "id.resp_p": 445,
  proto: "tcp",
  orig_bytes: 9_000_000_000,
  resp_bytes: 10,
});

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-dataleaving-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(cases, { pipeline, stateStore, superTimelineStore });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, superTimelineStore, stateStore };
}

async function importText(app: Parameters<typeof request>[0], text: string, filename: string): Promise<void> {
  expect((await request(app).post("/cases/c1/import").send({ text, filename })).status).toBe(202);
}

describe("GET /cases/:id/data-leaving (#3235)", () => {
  it("adds up imported Zeek conn bytes that live only in the super-timeline", async () => {
    const { app, superTimelineStore } = await harness();
    await importText(app, `${CONN}\n${INTERNAL}`, "conn.json");
    // The counters survive the import seam into the raw record (the dual-write), not only the parser.
    await pollFor("the raw record to hold the counters", async () => {
      const raw = await superTimelineStore.query("c1", { limit: 50 });
      return raw.events.some((e) => e.transfer?.sent === 5_000_000) ? raw : null;
    });
    const body = (await request(app).get("/cases/c1/data-leaving")).body;

    expect(body.destinations).toHaveLength(1);
    expect(body.destinations[0]).toMatchObject({ destination: "198.51.100.7", bytes: 5_000_000 });
    expect(body.counts.byteRows).toBe(2); // the external flow and the internal one
    expect(body.totalOut).toBe(5_000_000); // the 9 GB SMB copy to 10.0.9.9 is not "leaving"
  });

  it("counts a re-imported file once", async () => {
    const { app, stateStore } = await harness();
    await importText(app, CONN, "conn.json");
    await pollFor("first import", async () => {
      const res = await request(app).get("/cases/c1/data-leaving");
      return res.body.totalOut > 0 ? res.body : null;
    });
    await importText(app, CONN, "conn-again.json");
    // The second import has merged once the case state names it.
    await pollFor("second import merged", async () => {
      const state = await stateStore.load("c1");
      return JSON.stringify(state).includes("conn-again.json") ? state : null;
    });
    const res = await request(app).get("/cases/c1/data-leaving");
    expect(res.body.totalOut).toBe(5_000_000);
  });

  it("says volume unknown for a case with no byte telemetry", async () => {
    const { app } = await harness();
    const res = await request(app).get("/cases/c1/data-leaving");
    expect(res.status).toBe(200);
    expect(res.body.totalOut).toBe(0);
    expect(res.body.counts.byteRows).toBe(0);
  });
});

describe("GET /cases/:id/data-leaving on an unknown case (#3235)", () => {
  it("answers 404 and does not create a case folder", async () => {
    const { app } = await harness();
    const res = await request(app).get("/cases/no-such-case/data-leaving");
    expect(res.status).toBe(404);
    const created = await request(app)
      .post("/cases")
      .send({ caseId: "no-such-case", name: "n", investigator: "i", aiProvider: null });
    expect(created.status).toBe(201);
  });
});
