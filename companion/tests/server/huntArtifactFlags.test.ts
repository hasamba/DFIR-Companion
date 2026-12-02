import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import {
  VelociraptorClient,
  type VqlRunner,
  type VelociraptorApiConfig,
} from "../../src/integrations/velociraptor/velociraptorApi.js";
import type { ServerClients } from "../../src/integrations/serverSets/types.js";
import { stubServerClients } from "../helpers/serverClientsStub.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

// #3211: fleet and technique hunt suggestions that call an artifact the case's Velociraptor server does
// not have come back flagged (kept, never dropped); no server or a failed catalog read flags nothing.

const veloCfg: VelociraptorApiConfig = {
  apiConfigPath: "/x/api.yaml",
  binary: "velociraptor",
  timeoutMs: 5000,
  maxRows: 1000,
  maxOutputBytes: 1024 * 1024,
  guiUrl: "https://velo.example/",
};

const MISSING_VQL = "SELECT * FROM Artifact.Windows.Made.Up()";
const KNOWN_VQL = "SELECT * FROM Artifact.Windows.System.Pslist()";

function catalogRunner(names: string[] | "fail", calls: { n: number }): VqlRunner {
  return async (statements) => {
    if (statements[0].includes("artifact_definitions(")) {
      calls.n++;
      if (names === "fail") throw new Error("server unreachable");
      return {
        rows: names.map((name) => ({ name, type: name.includes(".Events.") ? "CLIENT_EVENT" : "CLIENT" })),
        raw: "",
      };
    }
    return { rows: [], raw: "" };
  };
}

const veloFor = (names: string[] | "fail", calls = { n: 0 }) =>
  new VelociraptorClient(veloCfg, catalogRunner(names, calls));

function perCase(clients: Record<string, VelociraptorClient>): ServerClients {
  const base = stubServerClients({});
  return {
    ...base,
    forCase: (id: string) => ({
      ok: true as const,
      servers: { setId: id, setName: id, velociraptor: clients[id] },
    }),
  };
}

async function makeApp(serverClients: ServerClients, vqls: string[], cases = ["c1"]) {
  const root = await mkdtemp(join(tmpdir(), "dfir-huntartifacts-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const canned = JSON.stringify({
    suggestions: vqls.map((vql, i) => ({ title: `Hunt ${i}`, rationale: "r", vql, severity: "High" })),
  });
  const provider = new MockProvider("mock", canned);
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, { pipeline, stateStore, aiConfigured: true, serverClients });
  for (const caseId of cases) {
    await request(app).post("/cases").send({ caseId, name: "n", investigator: "i", aiProvider: "mock" });
    await enableCaseAi(store, caseId);
    const s = emptyState(caseId);
    s.findings.push({
      id: "f1",
      severity: "High",
      title: "Webshell",
      description: "d",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "",
      lastUpdated: "",
      status: "open",
    });
    await stateStore.save(s);
  }
  return app;
}

const fleet = (app: Awaited<ReturnType<typeof makeApp>>, caseId = "c1") =>
  request(app).post(`/cases/${caseId}/velociraptor/suggest-hunts`).send({});

describe("hunt suggestions flag artifacts not on the server (#3211)", () => {
  it("fleet: keeps a hunt naming a missing artifact and flags it; a known artifact is not flagged", async () => {
    const app = await makeApp(perCase({ c1: veloFor(["Windows.System.Pslist"]) }), [MISSING_VQL, KNOWN_VQL]);
    const res = await fleet(app);
    expect(res.status).toBe(200);
    expect(res.body.suggestions).toHaveLength(2);
    const byVql = Object.fromEntries(res.body.suggestions.map((s: { vql: string }) => [s.vql, s]));
    expect(byVql[MISSING_VQL].unknownArtifacts).toEqual(["Windows.Made.Up"]);
    expect(byVql[KNOWN_VQL].unknownArtifacts).toBeUndefined();
  });

  it("technique: flags a hunt naming a missing artifact", async () => {
    const app = await makeApp(perCase({ c1: veloFor(["Windows.System.Pslist"]) }), [MISSING_VQL]);
    const res = await request(app)
      .post("/cases/c1/adversary-hints/hunt-technique")
      .send({ techniqueId: "T1053.005", techniqueName: "Scheduled Task" });
    expect(res.status).toBe(200);
    expect(res.body.suggestions[0].unknownArtifacts).toEqual(["Windows.Made.Up"]);
  });

  it("checks each case against its own server", async () => {
    const app = await makeApp(
      perCase({ c1: veloFor(["Windows.System.Pslist"]), c2: veloFor(["Windows.Made.Up"]) }),
      [MISSING_VQL],
      ["c1", "c2"],
    );
    expect((await fleet(app, "c1")).body.suggestions[0].unknownArtifacts).toEqual(["Windows.Made.Up"]);
    expect((await fleet(app, "c2")).body.suggestions[0].unknownArtifacts).toBeUndefined();
  });

  it("does not flag a call to an installed CLIENT_EVENT artifact", async () => {
    const vql = "SELECT * FROM Artifact.Windows.Events.ProcessCreation()";
    const app = await makeApp(perCase({ c1: veloFor(["Windows.Events.ProcessCreation"]) }), [vql]);
    expect((await fleet(app)).body.suggestions[0].unknownArtifacts).toBeUndefined();
  });

  it("flags nothing when the case has no Velociraptor server", async () => {
    const app = await makeApp(stubServerClients({}), [MISSING_VQL]);
    const res = await fleet(app);
    expect(res.body.suggestions).toHaveLength(1);
    expect(res.body.suggestions[0].unknownArtifacts).toBeUndefined();
  });

  it("flags nothing, and keeps the hunt, when the artifact list cannot be read", async () => {
    const app = await makeApp(perCase({ c1: veloFor("fail") }), [MISSING_VQL]);
    const res = await fleet(app);
    expect(res.status).toBe(200);
    expect(res.body.suggestions).toHaveLength(1);
    expect(res.body.suggestions[0].unknownArtifacts).toBeUndefined();
  });

  it("does not read the artifact list when no hunt calls an artifact", async () => {
    const calls = { n: 0 };
    const app = await makeApp(perCase({ c1: veloFor(["X"], calls) }), [
      "SELECT 'Artifact.Made.Up()' AS n FROM pslist()",
    ]);
    const res = await fleet(app);
    expect(res.body.suggestions).toHaveLength(1);
    expect(calls.n).toBe(0);
  });
});

describe("withArtifactFlags (#3211)", () => {
  it("flags only the VQL suggestions and keeps a mixed result's language hunts and notes", async () => {
    const { withArtifactFlags } = await import("../../src/routes/huntArtifactFlags.js");
    const ctx = {
      serverClients: perCase({ c1: veloFor(["Windows.System.Pslist"]) }),
      serverLogger: { info: () => {}, warn: () => {} },
    } as unknown as Parameters<typeof withArtifactFlags>[0];
    const languageHunts = [{ language: "kql", query: "Artifact.Not.Vql()" }];
    const out = await withArtifactFlags(ctx, "c1", {
      suggestions: [{ title: "t", vql: MISSING_VQL }],
      languageHunts,
      notes: ["n"],
    });
    expect(out.suggestions[0]).toMatchObject({ unknownArtifacts: ["Windows.Made.Up"] });
    expect(out.languageHunts).toBe(languageHunts);
    expect(out.notes).toEqual(["n"]);
  });
});
