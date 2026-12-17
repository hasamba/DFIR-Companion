import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline, setServerLogger } from "../../src/server.js";
import { createConsoleLogger } from "../../src/logging/logger.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TaggerStore, type PackRulesProvider } from "../../src/analysis/taggerStore.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import type { AnalysisRunManifest } from "../../src/analysis/analysisRunTypes.js";
import { hashManifestValue } from "../../src/analysis/analysisRunHash.js";

// #3747: a whole-file import's run record names the rules its pre-grade read (#3727) — the read the
// rows were graded with before the importer's floor and cap — not a second read taken at record time.
// The pack below switches from A to B right after its first read; the record must still name A.

const PACK_A = `stop-logging:
  any:
    - { field: description, contains: ['StopLogging'] }
  tags: ['trail-tamper']
  severity: High
`;
const PACK_B = `never-matches:
  any:
    - { field: description, contains: ['no-such-api-call-anywhere'] }
  tags: ['nothing']
  severity: High
`;

let dir: string;
let packReads: number;
let importLock: ImportLock | undefined;

const switchingPack: PackRulesProvider = {
  async activeRules() {
    const first = packReads++ === 0;
    return first
      ? { text: PACK_A, path: "/packs/a.yaml", id: "pack-a", label: "rule pack A (2026-09-01)" }
      : { text: PACK_B, path: "/packs/b.yaml", id: "pack-b", label: "rule pack B (2026-09-02)" };
  },
};

const cloudTrail = JSON.stringify({
  Records: [
    {
      eventVersion: "1.09",
      userIdentity: {
        type: "IAMUser",
        arn: "arn:aws:iam::123456789012:user/ops1",
        accountId: "123456789012",
        userName: "ops1",
      },
      eventTime: "2026-10-01T10:00:00Z",
      eventSource: "cloudtrail.amazonaws.com",
      eventName: "StopLogging",
      awsRegion: "us-east-1",
      sourceIPAddress: "198.51.100.7",
      eventID: "00000000-0000-4000-b000-000000000001",
      eventType: "AwsApiCall",
    },
  ],
});

const wazuhAlert = JSON.stringify({
  timestamp: "2026-05-02T10:00:00.000+0000",
  rule: { level: 3, description: "StopLogging seen in a forwarded audit line", id: "5501" },
  agent: { name: "srv1", id: "001" },
  full_log: "StopLogging",
});

async function waitFor<T>(fn: () => Promise<T | null | undefined>, ms = 8000): Promise<T> {
  const until = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > until) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 50));
  }
}

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-whole-rules-hash-"));
  packReads = 0;
  setServerLogger(createConsoleLogger("error"));
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.TAGGER_RULES_FILE;
});

afterEach(async () => {
  delete process.env.TAGGER_AUTO;
  // Drain the import section before removing the case (the Windows EBUSY of #3604).
  const until = Date.now() + 15_000;
  while (importLock?.isBusy("c1") && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
  importLock = undefined;
  await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

async function makeApp() {
  const cases = new CaseStore(join(dir, "cases"));
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const runStore = new AnalysisRunStore(cases, { appVersion: "0.0.0" });
  importLock = new ImportLock();
  const def = join(dir, "default.yaml");
  await writeFile(def, PACK_B);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(cases, {
    pipeline,
    stateStore,
    importMetaStore: new ImportMetaStore(cases),
    tagsStore: new TagsStore(cases, superTimelineStore),
    superTimelineStore,
    taggerStore: new TaggerStore(join(dir, "user.yaml"), [def], { pack: switchingPack }),
    analysisRunStore: runStore,
    importLock,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, runStore };
}

const importRecord = (runStore: AnalysisRunStore) =>
  waitFor<AnalysisRunManifest>(async () => (await runStore.list("c1")).find((r) => r.kind === "import"));

describe("a whole-file import's run record names the rules its pre-grade read (#3747)", () => {
  it("/import: the pack switched after the pre-grade read, the record names the pack that graded", async () => {
    const { app, runStore } = await makeApp();
    const res = await request(app).post("/cases/c1/import").send({ filename: "ct.json", text: cloudTrail });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const rec = await importRecord(runStore);
    expect(packReads).toBeGreaterThan(1); // B was active by the time the record was written
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_A));
  });

  it("/import-file of a small file: the record names the pack the pre-grade read", async () => {
    const { app, runStore } = await makeApp();
    const path = join(dir, "ct-small.json");
    await writeFile(path, cloudTrail);
    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const rec = await importRecord(runStore);
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_A));
  });

  it("a dedicated importer route (Wazuh): the record names the pack the pre-grade read", async () => {
    const { app, runStore } = await makeApp();
    const res = await request(app)
      .post("/cases/c1/import-wazuh")
      .send({ filename: "alerts.json", text: wazuhAlert });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const rec = await importRecord(runStore);
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_A));
  });

  it("with the pre-grade off (TAGGER_AUTO=false), the record keeps the active-now hash", async () => {
    process.env.TAGGER_AUTO = "false";
    const { app, runStore } = await makeApp();
    packReads = 1; // the pack reads as B from the start: no pre-grade read to name
    const res = await request(app).post("/cases/c1/import").send({ filename: "ct.json", text: cloudTrail });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const rec = await importRecord(runStore);
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_B));
  });
});
