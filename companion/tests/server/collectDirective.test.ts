import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { VeloHuntStore } from "../../src/analysis/veloHuntStore.js";
import { HuntOutcomeStore } from "../../src/analysis/huntOutcomeStore.js";
import {
  VelociraptorClient,
  type VqlRunner,
  type VelociraptorApiConfig,
  type VeloArtifactInfo,
  type CollectLaunchResult,
} from "../../src/integrations/velociraptor/velociraptorApi.js";
import { veloServerClients, stubServerClients } from "../helpers/serverClientsStub.js";

const veloCfg: VelociraptorApiConfig = {
  apiConfigPath: "/x/api.yaml",
  binary: "velociraptor",
  timeoutMs: 5000,
  maxRows: 1000,
  maxOutputBytes: 1024 * 1024,
  guiUrl: "https://velo.example/",
};
const runner: VqlRunner = async () => ({ rows: [], raw: "" });

// #3312: a client that records what reached the endpoint and serves canned artifact definitions.
class CapturingVelo extends VelociraptorClient {
  launched: string[] = [];
  definitionsRead = 0;
  wholeArtifacts: (string | undefined)[] = [];
  constructor(
    private readonly defs: { name: string; parameters?: { name: string; type?: string }[] }[] | Error,
  ) {
    super(veloCfg, runner);
  }
  override async listClientArtifacts(): Promise<VeloArtifactInfo[]> {
    this.definitionsRead++;
    if (this.defs instanceof Error) throw this.defs;
    return this.defs.map((d) => ({ description: "", type: "client", ...d })) as VeloArtifactInfo[];
  }
  override async collectFromHost(
    hostname: string,
    vql: string,
    _description: string,
    wholeArtifact?: string,
  ): Promise<CollectLaunchResult> {
    this.launched.push(vql);
    this.wholeArtifacts.push(wholeArtifact);
    return {
      clientId: "C.1",
      flowId: "F.1",
      hostname,
      artifact: "Custom.X",
      sources: ["Pivot0"],
      guiUrl: "",
    };
  }
}

async function makeApp(opts: { withVelo?: boolean; client?: VelociraptorClient } = {}) {
  const root = await mkdtemp(join(tmpdir(), "dfir-collectdir-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    veloHuntStore: new VeloHuntStore(store),
    huntOutcomeStore: new HuntOutcomeStore(store),
    aiConfigured: false,
    ...(opts.withVelo === false
      ? { serverClients: stubServerClients({}) }
      : { serverClients: veloServerClients(opts.client ?? new VelociraptorClient(veloCfg, runner)) }),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app };
}

describe("POST /cases/:id/velociraptor/collect-directive (#8 phase 3)", () => {
  it("is 501 when Velociraptor is not configured", async () => {
    const { app } = await makeApp({ withVelo: false });
    const res = await request(app)
      .post("/cases/c1/velociraptor/collect-directive")
      .send({ hostname: "DC01", artifact: "Windows.NTFS.MFT" });
    expect(res.status).toBe(501);
  });

  it("is 400 when the hostname is missing", async () => {
    const { app } = await makeApp();
    const res = await request(app)
      .post("/cases/c1/velociraptor/collect-directive")
      .send({ artifact: "Windows.NTFS.MFT" });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/hostname/i);
  });

  it("is 400 when the directive maps to no Velociraptor artifact", async () => {
    const { app } = await makeApp();
    const res = await request(app)
      .post("/cases/c1/velociraptor/collect-directive")
      .send({ hostname: "DC01", logSource: "ask the network team about the firewall" });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/could not map|manually/i);
  });

  it("resolves a valid artifact and attempts the collection (host not enrolled → 502, not a resolve failure)", async () => {
    const { app } = await makeApp();
    // The mock client store has no enrolled 'DC01', so collectHostResolved throws → 502. This proves the
    // route resolved the artifact VQL and reached the deploy path (a resolve failure would be a 400).
    const res = await request(app)
      .post("/cases/c1/velociraptor/collect-directive")
      .send({ hostname: "DC01", logSource: "Security.evtx 4624" });
    expect([200, 502]).toContain(res.status);
    expect(res.status).not.toBe(400);
  });
});

describe("collect-directive with the request's UTC window (#3312)", () => {
  const WINDOW = { start: "2026-11-02T08:00:00.000Z", end: "2026-11-02T18:00:00.000Z" };
  const EVTX = "Windows.EventLogs.Evtx";
  const both = [
    {
      name: EVTX,
      parameters: [
        { name: "DateAfter", type: "timestamp" },
        { name: "DateBefore", type: "timestamp" },
      ],
    },
  ];
  const post = (app: Parameters<typeof request>[0], body: Record<string, unknown>) =>
    request(app)
      .post("/cases/c1/velociraptor/collect-directive")
      .send({ hostname: "DC01", artifact: EVTX, ...body });

  it("launches the artifact bounded by both ends of the window and says so", async () => {
    const client = new CapturingVelo(both);
    const { app } = await makeApp({ client });
    const res = await post(app, { timeScope: WINDOW });
    expect(res.status).toBe(200);
    expect(client.launched).toEqual([
      `SELECT * FROM Artifact.${EVTX}(DateAfter="${WINDOW.start}", DateBefore="${WINDOW.end}")`,
    ]);
    expect(res.body.window).toMatchObject({ kind: "full", ...WINDOW, label: "2026-11-02 08:00–18:00 UTC" });
    // #4208: the button's windowed collection still counts as its artifact.
    expect(client.wholeArtifacts).toEqual([EVTX]);
  });

  it("keeps today's unbounded launch when no window is sent, without reading definitions", async () => {
    const client = new CapturingVelo(both);
    const { app } = await makeApp({ client });
    const res = await post(app, {});
    expect(res.status).toBe(200);
    expect(client.launched).toEqual([`SELECT * FROM Artifact.${EVTX}()`]);
    expect(client.definitionsRead).toBe(0);
    expect(res.body.window).toBeUndefined();
  });

  it("is 400 and launches nothing for a malformed window (end before start)", async () => {
    const client = new CapturingVelo(both);
    const { app } = await makeApp({ client });
    const res = await post(app, { timeScope: { start: WINDOW.end, end: WINDOW.start } });
    expect(res.status).toBe(400);
    expect(client.launched).toEqual([]);
  });

  it("refuses again when the accepted bound is not the one the server would apply", async () => {
    const client = new CapturingVelo([
      { name: EVTX, parameters: [{ name: "DateAfter", type: "timestamp" }] },
    ]);
    const { app } = await makeApp({ client });
    const res = await post(app, { timeScope: WINDOW, acceptScope: { end: WINDOW.end } });
    expect(res.status).toBe(409);
    expect(res.body.effective).toEqual({ start: WINDOW.start });
    expect(client.launched).toEqual([]);
  });

  it("is 400 for shorthand or nonexistent dates, launching nothing", async () => {
    const client = new CapturingVelo(both);
    const { app } = await makeApp({ client });
    for (const timeScope of [
      { start: "8", end: WINDOW.end },
      { start: "2026-11-31T08:00:00Z", end: "2026-12-02T08:00:00Z" },
    ]) {
      const res = await post(app, { timeScope });
      expect(res.status).toBe(400);
    }
    expect(client.launched).toEqual([]);
  });

  it("is 400 for a window with only a start", async () => {
    const client = new CapturingVelo(both);
    const { app } = await makeApp({ client });
    const res = await post(app, { timeScope: { start: WINDOW.start } });
    expect(res.status).toBe(400);
    expect(client.launched).toEqual([]);
  });

  it("refuses (409, nothing launched) when the artifact takes no time range — the analyst decides", async () => {
    const client = new CapturingVelo([{ name: EVTX, parameters: [{ name: "EvtxGlob" }] }]);
    const { app } = await makeApp({ client });
    const res = await post(app, { timeScope: WINDOW });
    expect(res.status).toBe(409);
    expect(res.body.fallback).toBe("full");
    expect(res.body.error).toMatch(/no time range/i);
    expect(client.launched).toEqual([]);
  });

  it("refuses (409) when the definitions cannot be read, rather than broadening silently", async () => {
    const client = new CapturingVelo(new Error("server unreachable"));
    const { app } = await makeApp({ client });
    const res = await post(app, { timeScope: WINDOW });
    expect(res.status).toBe(409);
    expect(res.body.fallback).toBe("full");
    expect(client.launched).toEqual([]);
  });

  it("offers a one-bound collection as partial, and launches it only once the analyst accepts", async () => {
    const client = new CapturingVelo([
      { name: EVTX, parameters: [{ name: "DateBefore", type: "timestamp" }] },
    ]);
    const { app } = await makeApp({ client });
    const refused = await post(app, { timeScope: WINDOW });
    expect(refused.status).toBe(409);
    expect(refused.body).toMatchObject({ fallback: "partial", label: "until 2026-11-02 18:00 UTC" });
    expect(client.launched).toEqual([]);

    const res = await post(app, { timeScope: WINDOW, acceptScope: { end: WINDOW.end } });
    expect(res.status).toBe(200);
    expect(client.launched).toEqual([`SELECT * FROM Artifact.${EVTX}(DateBefore="${WINDOW.end}")`]);
    expect(res.body.window).toMatchObject({ kind: "partial", end: WINDOW.end });
    expect(res.body.window.start).toBeUndefined();
  });
});
