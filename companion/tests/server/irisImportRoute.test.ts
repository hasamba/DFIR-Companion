import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import type { IrisClient } from "../../src/integrations/iris/irisClient.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";
import { waitForEvents } from "../helpers/caseWaits.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import type { ServerClients } from "../../src/integrations/serverSets/types.js";

// A lightweight stand-in for the IRIS client — only the read methods the import path calls.
function mockIris(over: Partial<Record<string, unknown>> = {}): IrisClient {
  const base = {
    async ping() {},
    async listCases() {
      return [{ caseId: 7, caseName: "Ransomware FS01" }];
    },
    async findCaseByName(name: string) {
      return name === "Ransomware FS01" ? { caseId: 7, caseName: name } : null;
    },
    async getRawAssets() {
      return [{ asset_id: 1, asset_name: "DC01", asset_compromise_status_id: 1 }];
    },
    async getRawIocs() {
      return [{ ioc_id: 1, ioc_value: "8.8.8.8", ioc_type: "ip-dst" }];
    },
    async getRawTimeline() {
      return [
        {
          event_id: 1,
          event_title: "C2 beacon",
          event_content: "C2 beacon\nAsset: DC01",
          event_date: "2026-06-04T13:00:00.000000",
          event_tz: "+00:00",
          event_color: "#f97316",
          event_tags: "high,T1071",
        },
      ];
    },
    ...over,
  };
  return base as unknown as IrisClient;
}

// Every case and the default set hold one IRIS client. invalidate() (what POST /iris/reconnect
// calls) swaps in whatever `rebuildIrisClient` yields, like a set edited and re-resolved.
function irisServerClients(opts: {
  irisClient?: IrisClient;
  rebuildIrisClient?: () => IrisClient | undefined;
}): ServerClients {
  let current = opts.irisClient;
  const result = () => ({
    ok: true as const,
    servers: { setId: "s", setName: "S", iris: current, irisPush: { baseUrl: "https://iris.example.com" } },
  });
  return {
    forCase: result,
    forDefault: result,
    forSet: result,
    forInput: () => ({ servers: result().servers, errors: {} }),
    invalidate: () => {
      if (opts.rebuildIrisClient) current = opts.rebuildIrisClient();
    },
  };
}

async function makeApp(
  opts: { irisClient?: IrisClient; rebuildIrisClient?: () => IrisClient | undefined } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "dfir-iris-import-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const statuses: string[] = [];
  const app = createApp(store, {
    pipeline,
    stateStore,
    superTimelineStore: new SuperTimelineStore(store),
    importMetaStore: new ImportMetaStore(store),
    forensicGateControlStore: new ForensicGateControlStore(store),
    taggerStore: new TaggerStore(join(root, "user-tags.yaml"), [
      join(import.meta.dirname, "..", "..", "data", "tags.yaml"),
    ]),
    serverClients: irisServerClients(opts),
    onAiStatus: (_caseId, s) => void statuses.push(s.status),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const finished = () =>
    pollFor("the import to finish", async () => statuses.find((s) => s === "idle" || s === "error"));
  return { app, stateStore, finished };
}

describe("DFIR-IRIS import routes (issue #88)", () => {
  it("GET /iris/cases is 501 when IRIS is not configured", async () => {
    const { app } = await makeApp({});
    const res = await request(app).get("/iris/cases");
    expect(res.status).toBe(501);
  });

  it("GET /iris/cases lists cases when configured", async () => {
    const { app } = await makeApp({ irisClient: mockIris() });
    const res = await request(app).get("/iris/cases");
    expect(res.status).toBe(200);
    expect(res.body.cases).toEqual([{ caseId: 7, caseName: "Ransomware FS01" }]);
  });

  it("POST /cases/:id/iris-import is 501 when IRIS is not configured", async () => {
    const { app } = await makeApp({});
    const res = await request(app).post("/cases/c1/iris-import").send({ irisCaseId: 7 });
    expect(res.status).toBe(501);
  });

  it("400s when neither irisCaseId nor irisCaseName is given", async () => {
    const { app } = await makeApp({ irisClient: mockIris() });
    const res = await request(app).post("/cases/c1/iris-import").send({});
    expect(res.status).toBe(400);
  });

  it(
    "imports an IRIS case (by id) into the forensic timeline + IOCs",
    async () => {
      const { app, stateStore } = await makeApp({ irisClient: mockIris() });
      const res = await request(app).post("/cases/c1/iris-import").send({ irisCaseId: 7 });
      expect(res.status).toBe(202);
      expect(res.body.caseName).toBe("Ransomware FS01");
      expect(res.body.timeline).toBe(1);
      expect(await waitForEvents(stateStore, "c1")).toBeGreaterThan(0);
      const state = await stateStore.load("c1");
      expect(state.iocs.some((i) => i.value === "8.8.8.8")).toBe(true);
      expect(state.forensicTimeline.some((e) => (e.sources ?? []).includes("DFIR-IRIS"))).toBe(true);
    },
    POLL_TIMEOUT_MS * 2,
  ); // one waitForEvents budget, doubled to leave room for setup + assertions

  it(
    "resolves the IRIS case by name",
    async () => {
      const { app, stateStore } = await makeApp({ irisClient: mockIris() });
      const res = await request(app).post("/cases/c1/iris-import").send({ irisCaseName: "Ransomware FS01" });
      expect(res.status).toBe(202);
      expect(await waitForEvents(stateStore, "c1")).toBeGreaterThan(0);
    },
    POLL_TIMEOUT_MS * 2,
  );

  // #4379: the route called the importer directly, so nothing was tagged and no Info row was demoted.
  it(
    "grades the events like every other import: raises a known-bad one, moves plain Info ones out",
    async () => {
      const row = (id: number, title: string, body = title) => ({
        event_id: id,
        event_title: title,
        event_content: body,
        event_date: `2026-06-04T13:0${id}:00.000000`,
        event_tz: "+00:00",
      });
      const plain = "Analyst opened the ticket";
      const theft = "Copied C:\\Windows\\NTDS\\ntds.dit to a share";
      const { app, stateStore, finished } = await makeApp({
        irisClient: mockIris({
          getRawTimeline: async () => [row(1, plain), row(2, theft), row(3, "File copied", theft)],
        }),
      });
      const res = await request(app).post("/cases/c1/iris-import").send({ irisCaseId: 7 });
      expect(res.status).toBe(202);
      expect(res.body.file).toBe("0001_Ransomware_FS01.json");
      expect(await finished()).toBe("idle");

      const forensic = (await stateStore.load("c1")).forensicTimeline;
      expect(forensic.find((e) => e.description === theft)?.severity).toBe("High");
      // The title says nothing; the body does.
      expect(forensic.find((e) => e.description === `File copied — ${theft}`)?.severity).toBe("High");
      expect(forensic.filter((e) => e.severity === "Info")).toEqual([]);
      const all = (await request(app).get("/cases/c1/super-timeline")).body as {
        events: Array<{ description: string }>;
      };
      expect(all.events.map((e) => e.description)).toEqual(expect.arrayContaining([plain, theft]));
      const meta = await pollFor("the IRIS import record", async () => {
        const m = (await request(app).get("/cases/c1/import-meta")).body as Record<string, unknown>;
        return m.lastImportFile === res.body.file ? m : undefined;
      });
      expect(meta.lastImportKind).toBe("iris");
    },
    POLL_TIMEOUT_MS * 2,
  );

  it("502s when the IRIS case name does not resolve", async () => {
    const { app } = await makeApp({ irisClient: mockIris() });
    const res = await request(app).post("/cases/c1/iris-import").send({ irisCaseName: "Nope" });
    expect(res.status).toBe(502);
  });

  it("POST /iris/reconnect reports not-configured when the rebuild yields no client", async () => {
    const { app } = await makeApp({ rebuildIrisClient: () => undefined });
    const res = await request(app).post("/iris/reconnect");
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ configured: false, ok: false });
  });

  it("POST /iris/reconnect pings the rebuilt client and reports ok", async () => {
    const { app } = await makeApp({ rebuildIrisClient: () => mockIris() });
    const res = await request(app).post("/iris/reconnect");
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ configured: true, ok: true });
  });

  it("POST /iris/reconnect reports a reachability failure (configured but ping throws)", async () => {
    const down = mockIris({
      async ping() {
        throw new Error("ECONNREFUSED");
      },
    });
    const { app } = await makeApp({ rebuildIrisClient: () => down });
    const res = await request(app).post("/iris/reconnect");
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ configured: true, ok: false });
    expect(res.body.error).toMatch(/ECONNREFUSED/);
  });

  it("a successful reconnect swaps in the client so /iris/cases then works", async () => {
    const { app } = await makeApp({ rebuildIrisClient: () => mockIris() }); // no client at startup
    expect((await request(app).get("/iris/cases")).status).toBe(501);
    await request(app).post("/iris/reconnect");
    const res = await request(app).get("/iris/cases");
    expect(res.status).toBe(200);
    expect(res.body.cases).toHaveLength(1);
  });
});
