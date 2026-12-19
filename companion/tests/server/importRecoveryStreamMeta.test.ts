import { describe, it, expect, vi } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { registerImportResumeHandler } from "../../src/routes/importRecovery.js";
import { consumeCloudStreamDisclosure } from "../../src/routes/importCloudStream.js";
import { describeCloudStreamDisclosure } from "../../src/analysis/cloudStreamDisclosure.js";
import type { RouteContext } from "../../src/routes/context.js";
import { streamDisclosure } from "../helpers/cloudStreamDisclosureFixture.js";

type ResumeHandler = (job: unknown, signal: AbortSignal) => Promise<unknown>;

// #3883: a resumed streamed cloud import re-ran through runDiskImport, which stashes the import's
// disclosure, but the resume never consumed it. Its import summary recorded linesIn 0 and no
// stream disclosure, unlike the same file imported without a crash.

const STREAMED = "0009_appgw.jsonl";
const PLAIN = "0010_chainsaw.json";

// A large App Gateway export: 60,000 records, summaries capped at the first 25,000.
const DISCLOSURE = streamDisclosure({
  kind: "azureappgateway",
  format: "jsonl",
  records: 60000,
  aggregatedRows: { medium: 120, low: 4000, info: 55000 },
  mediumOverflow: { ruleActorBudget: 40, importBudget: 0, failedReadBudget: 0 },
  summaryWindow: { max: 25000, records: 60000, truncated: true },
});

async function harness(caseId: string) {
  const root = await mkdtemp(join(tmpdir(), "dfir-resume-streammeta-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  await mkdir(store.importsDir(caseId), { recursive: true });
  await writeFile(join(store.importsDir(caseId), STREAMED), '{"a":1}\n', "utf8");
  await writeFile(join(store.importsDir(caseId), PLAIN), "[]\n", "utf8");
  let handler: ResumeHandler | undefined;
  const jobManager = {
    registerResumeHandler: (_kind: string, h: ResumeHandler) => {
      handler = h;
    },
    checkpoint: async () => {},
    progress: () => {},
    warn: async () => {},
  };
  const importCloudFile = vi.fn(async (id: string) => ({
    state: await stateStore.load(id),
    disclosure: DISCLOSURE,
  }));
  const record = vi.fn(async (_caseId: string, _meta: Record<string, unknown>) => {});
  const ctx = {
    store,
    importLock: new ImportLock(),
    options: { pipeline: { importCloudFile }, stateStore, jobManager, importMetaStore: { record } },
    dispatchImport: vi.fn(async () => undefined),
    pushImportCheckpoint: async () => {},
    demoteForensicForCase: async (id: string) => stateStore.load(id),
    applyWhitelistToCase: async () => ({ added: 0 }),
    applyNsrlToCase: async () => ({ added: 0 }),
    applyDeobfuscationToCase: async () => ({ added: 0 }),
    recordImportFailure: () => {},
    resynthesizeInBackground: () => {},
    serverLogger: { info: () => {}, warn: () => {}, debug: () => {}, error: () => {} },
  } as unknown as RouteContext;
  registerImportResumeHandler(ctx);
  if (!handler) throw new Error("handler not registered");
  const resume = handler;
  const run = (kind: string, storedName: string, streaming: boolean) =>
    resume(
      {
        id: `j-${storedName}`,
        caseId,
        kind: "import",
        parameters: {
          kind,
          storedName,
          sequence: 9,
          importedAt: "2026-09-21T12:00:00.000Z",
          minSeverity: null,
          streaming,
        },
        lastCheckpoint: undefined,
      },
      new AbortController().signal,
    );
  return { run, record, importCloudFile };
}

describe("import resume — streamed cloud import summary (#3883)", () => {
  it("records the streamed record count and disclosure, and consumes the stash", async () => {
    const { run, record, importCloudFile } = await harness("c-stream");
    await run("azureappgateway", STREAMED, true);
    expect(importCloudFile).toHaveBeenCalledTimes(1);
    expect(record).toHaveBeenCalledTimes(1);
    const meta = record.mock.calls[0][1];
    expect(meta.linesIn).toBe(60000);
    expect(meta.streamDisclosure).toEqual(describeCloudStreamDisclosure(DISCLOSURE));
    expect(consumeCloudStreamDisclosure("c-stream", STREAMED)).toBeNull();
  });

  it("a whole-text resume still counts its lines and carries no stream disclosure", async () => {
    const { run, record, importCloudFile } = await harness("c-plain");
    await run("chainsaw", PLAIN, false);
    expect(importCloudFile).not.toHaveBeenCalled();
    const meta = record.mock.calls[0][1];
    expect(meta.linesIn).toBe(2);
    expect(meta).not.toHaveProperty("streamDisclosure");
  });
});
