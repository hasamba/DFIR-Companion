import { describe, it, expect } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";
import {
  fingerprintStoreFor,
  launchFingerprints,
} from "../../src/analysis/ai/watson/velo/fingerprintIndex.js";

const CANNED_VQL = "SELECT FullPath FROM glob(globs='C:/inetpub/wwwroot/**/*.aspx')";
const cannedSuggestions = JSON.stringify({
  suggestions: [
    {
      title: "Hunt ASPX webshells fleet-wide",
      rationale: "spread check",
      vql: CANNED_VQL,
      severity: "High",
      mitreTechniques: ["T1505.003"],
      relatedFindingIds: ["f1"],
    },
  ],
});

async function makeApp(provider: MockProvider | undefined) {
  const root = await mkdtemp(join(tmpdir(), "dfir-suggest-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, { pipeline, stateStore, aiConfigured: Boolean(provider) });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "n", investigator: "i", aiProvider: provider ? "mock" : null });
  await enableCaseAi(store, "c1");
  return { app, stateStore, store };
}

async function seedFinding(stateStore: StateStore) {
  const s = emptyState("c1");
  s.findings.push({
    id: "f1",
    severity: "Critical",
    title: "Webshell on WEB01",
    description: "ASPX webshell",
    relatedIocs: [],
    mitreTechniques: ["T1505.003"],
    sourceScreenshots: [],
    firstSeen: "",
    lastUpdated: "",
    status: "open",
  });
  await stateStore.save(s);
}

describe("POST /cases/:id/velociraptor/suggest-hunts", () => {
  it("returns AI-suggested fleet hunts when an AI provider is configured", async () => {
    const { app, stateStore } = await makeApp(new MockProvider("mock", cannedSuggestions));
    await seedFinding(stateStore);
    const res = await request(app).post("/cases/c1/velociraptor/suggest-hunts").send({});
    expect(res.status).toBe(200);
    expect(res.body.suggestions).toHaveLength(1);
    expect(res.body.suggestions[0].vql).toContain("glob");
  });

  it("returns [] (no AI spend) on a case with no findings or events", async () => {
    const { app, stateStore } = await makeApp(new MockProvider("mock", cannedSuggestions));
    await stateStore.save(emptyState("c1"));
    const res = await request(app).post("/cases/c1/velociraptor/suggest-hunts").send({});
    expect(res.status).toBe(200);
    expect(res.body.suggestions).toEqual([]);
  });

  it("501s when no AI provider is configured", async () => {
    const { app, stateStore } = await makeApp(undefined);
    await seedFinding(stateStore);
    const res = await request(app).post("/cases/c1/velociraptor/suggest-hunts").send({});
    expect(res.status).toBe(501);
  });

  it("accepts an excludeVql for per-card regenerate (#157)", async () => {
    const { app, stateStore } = await makeApp(new MockProvider("mock", cannedSuggestions));
    await seedFinding(stateStore);
    const res = await request(app)
      .post("/cases/c1/velociraptor/suggest-hunts")
      .send({ excludeVql: "SELECT * FROM pslist()" });
    expect(res.status).toBe(200);
    expect(res.body.suggestions).toHaveLength(1); // regen still returns a suggestion (the model is asked to vary it)
  });

  // #3208: the runtime pipeline reads the case's real, uncapped deploy index.
  it("excludes a hunt the case's deploy index says already ran", async () => {
    const { app, stateStore, store } = await makeApp(new MockProvider("mock", cannedSuggestions));
    await seedFinding(stateStore);
    await fingerprintStoreFor(store).add("c1", launchFingerprints(CANNED_VQL));
    const res = await request(app).post("/cases/c1/velociraptor/suggest-hunts").send({});
    expect(res.status).toBe(200);
    expect(res.body.suggestions).toEqual([]);
  });

  it("still answers, from the ledger alone, when the deploy index file is corrupt", async () => {
    const { app, stateStore, store } = await makeApp(new MockProvider("mock", cannedSuggestions));
    await seedFinding(stateStore);
    await mkdir(store.stateDir("c1"), { recursive: true });
    await writeFile(join(store.stateDir("c1"), "hunt-fingerprints.json"), "{not json", "utf8");
    const res = await request(app).post("/cases/c1/velociraptor/suggest-hunts").send({});
    expect(res.status).toBe(200);
    expect(res.body.suggestions).toHaveLength(1);
  });
});
