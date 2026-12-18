import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import {
  VelociraptorClient,
  type VqlRunner,
  type VelociraptorApiConfig,
} from "../../src/integrations/velociraptor/velociraptorApi.js";
import { veloServerClients } from "../helpers/serverClientsStub.js";

// #3793: VQL holding an invisible or text-direction character (US-396) is refused up front by both
// bare VQL routes as a 400 — /velociraptor/hunt used to answer 502 and audit a failed fleet hunt
// that never reached the server, and /velociraptor/run ran it unchecked.

const veloCfg: VelociraptorApiConfig = {
  apiConfigPath: "/x/api.yaml",
  binary: "velociraptor",
  timeoutMs: 5000,
  maxRows: 1000,
  maxOutputBytes: 1024 * 1024,
};

async function makeApp() {
  const calls: string[][] = [];
  const runner: VqlRunner = async (statements) => {
    calls.push(statements);
    if (statements[0].includes("hunt(")) {
      return { rows: [{ Hunt: { HuntId: "H.TEST1", state: "RUNNING" } }], raw: "" };
    }
    return { rows: [{ a: 1 }], raw: "" };
  };
  const root = await mkdtemp(join(tmpdir(), "dfir-velo-hidden-"));
  const store = new CaseStore(root);
  const activityLogStore = new ActivityLogStore(store);
  const app = createApp(store, {
    activityLogStore,
    serverClients: veloServerClients(new VelociraptorClient(veloCfg, runner)),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, activityLogStore, calls };
}

const ZWSP = "SELECT 1 AS a​ FROM scope()";
const RLO = "SELECT 1 AS a‮ FROM scope()";

describe("bare VQL routes refuse hidden characters (#3793)", () => {
  it.each([
    ["/velociraptor/hunt", ZWSP, /U\+200B/],
    ["/velociraptor/hunt", RLO, /U\+202E/],
    ["/velociraptor/run", ZWSP, /U\+200B/],
    ["/velociraptor/run", RLO, /U\+202E/],
  ])("%s refuses %j as a 400 without running or logging it", async (route, vql, code) => {
    const { app, activityLogStore, calls } = await makeApp();
    const res = await request(app).post(route).send({ vql, description: "d", caseId: "c1" });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(code);
    expect(calls).toHaveLength(0);
    expect(await activityLogStore.load("c1", { category: "hunt" })).toHaveLength(0);
  });

  it.each(["/velociraptor/hunt", "/velociraptor/run"])("%s still accepts a clean query", async (route) => {
    const { app } = await makeApp();
    const res = await request(app).post(route).send({ vql: "SELECT 1 AS a FROM scope()", caseId: "c1" });
    expect(res.status).toBe(200);
  });
});
