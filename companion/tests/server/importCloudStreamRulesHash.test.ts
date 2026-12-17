import { describe, expect, it, beforeEach, afterEach } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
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

// #3591: a streamed cloud import's run record names the rules the import itself used — the
// pre-grader's read at the start of the stream — not a separate read taken after the settle. When
// the pre-grader is off the record keeps the "active now" hash; an import that did not stream names
// its whole-file pre-grade read (#3747, tests/server/importWholeFileRulesHash.test.ts).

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

// A rule pack switched from A to B right after its first read — the open of the import.
const switchingPack: PackRulesProvider = {
  async activeRules() {
    const first = packReads++ === 0;
    return first
      ? { text: PACK_A, path: "/packs/a.yaml", id: "pack-a", label: "rule pack A (2026-09-01)" }
      : { text: PACK_B, path: "/packs/b.yaml", id: "pack-b", label: "rule pack B (2026-09-02)" };
  },
};

const record = (i: number, eventName: string) => ({
  eventVersion: "1.09",
  userIdentity: {
    type: "IAMUser",
    arn: `arn:aws:iam::123456789012:user/ops${i}`,
    accountId: "123456789012",
    userName: `ops${i}`,
  },
  eventTime: "2026-10-01T10:00:00Z",
  eventSource: eventName === "StopLogging" ? "cloudtrail.amazonaws.com" : "iam.amazonaws.com",
  eventName,
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  eventID: `00000000-0000-4000-b000-${String(i).padStart(12, "0")}`,
  eventType: "AwsApiCall",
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
  dir = await mkdtemp(join(tmpdir(), "dfir-cloud-rules-hash-"));
  packReads = 0;
  setServerLogger(createConsoleLogger("error"));
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.TAGGER_RULES_FILE;
});

afterEach(async () => {
  delete process.env.TAGGER_AUTO;
  // The import's record appears before its continuation (deobfuscation over the case database)
  // finishes; it holds the import section until the very end. Deleting the case under it is the
  // Windows EBUSY of #3604, so drain first, then remove with retries for transient contention.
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

async function importGzip(app: Parameters<typeof request>[0]) {
  const path = join(dir, "123456789012_CloudTrail_us-east-1_20261001T1000Z_EXAMPLE.json.gz");
  await writeFile(
    path,
    gzipSync(JSON.stringify({ Records: [record(1, "StopLogging"), record(2, "ListUsers")] })),
  );
  const res = await request(app).post("/cases/c1/import-file").send({ path });
  expect(res.status, JSON.stringify(res.body)).toBe(202);
}

describe("a streamed cloud import's run record names the rules it used (#3591)", () => {
  it("a pack switched mid-import: the import record names the pack the pre-grader read", async () => {
    const { app, runStore } = await makeApp();
    await importGzip(app);
    const rec = await importRecord(runStore);
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_A));

    // The stashed hash was used once: the next, unstreamed import of the case names its own read (B).
    const small = JSON.stringify({ Records: [record(3, "ListUsers")] });
    const res = await request(app).post("/cases/c1/import").send({ filename: "ct.json", text: small });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const next = await waitFor(async () => {
      const imports = (await runStore.list("c1")).filter((r) => r.kind === "import");
      return imports.length === 2 ? imports.find((r) => r.id !== rec.id) : null;
    });
    expect(next?.versions.rules).toBe(hashManifestValue(PACK_B));
  });

  it("with the pre-grader off (TAGGER_AUTO=false), the record keeps the active-now hash", async () => {
    process.env.TAGGER_AUTO = "false";
    const { app, runStore } = await makeApp();
    packReads = 1; // the pack already reads as B: no pre-grader read, so the record's read is B
    await importGzip(app);
    const rec = await importRecord(runStore);
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_B));
  });

  it("a small cloud import that does not stream names its own whole-file pre-grade read", async () => {
    const { app, runStore } = await makeApp();
    packReads = 1; // the pack already reads as B: the whole-file pre-grade reads B (#3747)
    const small = JSON.stringify({ Records: [record(3, "StopLogging")] });
    const res = await request(app).post("/cases/c1/import").send({ filename: "ct.json", text: small });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const rec = await importRecord(runStore);
    expect(rec.versions.rules).toBe(hashManifestValue(PACK_B));
  });
});
