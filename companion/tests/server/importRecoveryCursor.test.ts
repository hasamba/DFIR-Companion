import { describe, it, expect, vi } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { registerImportResumeHandler } from "../../src/routes/importRecovery.js";
import { createImportJobTracking } from "../../src/routes/importJobTracking.js";
import type { RouteContext, ImportBase } from "../../src/routes/context.js";
import type { JobManager, RegisteredJob } from "../../src/analysis/jobManager.js";
import { sanitizeManifestValue } from "../../src/analysis/analysisRunHash.js";
import {
  IMPORT_ITEM_CURSOR_START,
  importItemCursorSchema,
  type ImportItemCursor,
} from "../../src/analysis/importItemCursor.js";

type ResumeHandler = (job: unknown, signal: AbortSignal) => Promise<unknown>;

// #3293: the unified Import button's CSV/log job checkpoints an item cursor; the resume handler hands
// it to the extraction instead of a batch number. Jobs saved before the cursor keep the old path.

const CURSOR: ImportItemCursor = {
  format: "import-items-v1",
  batchesDone: 3,
  itemsDone: 96,
  itemsTotal: 5000,
  itemsHash: "a".repeat(64),
};

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-resume-cursor-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  await mkdir(store.importsDir("c1"), { recursive: true });
  await writeFile(join(store.importsDir("c1"), "0003_edr.csv"), "a,b\n1,2\n", "utf8");
  await writeFile(join(store.importsDir("c1"), "0007_chainsaw.json"), "[]", "utf8");
  let handler: ResumeHandler | undefined;
  const checkpoint = vi.fn(async (_id: string, _input: Record<string, unknown>) => {});
  const jobManager = {
    registerResumeHandler: (_kind: string, h: ResumeHandler) => (handler = h),
    checkpoint,
    progress: () => {},
    warn: async () => {},
  };
  const dispatchImport = vi.fn(async (_k: string, _c: string, _t: string, base: ImportBase) => {
    await base.onProgress?.(4, 9, { ...CURSOR, batchesDone: 4, itemsDone: 130 });
  });
  const ctx = {
    store,
    importLock: new ImportLock(),
    options: { pipeline: {}, stateStore, jobManager },
    getControl: async () => ({ enabled: true, lastAnalyzedSeq: 0 }),
    dispatchImport,
    demoteForensicForCase: async (caseId: string) => stateStore.load(caseId),
    applyWhitelistToCase: async () => ({ added: 0 }),
    applyNsrlToCase: async () => ({ added: 0 }),
    applyDeobfuscationToCase: async () => ({ added: 0 }),
    recordImportFailure: () => {},
    resynthesizeInBackground: () => {},
    serverLogger: { info: () => {}, warn: () => {}, debug: () => {}, error: () => {} },
  } as unknown as RouteContext;
  registerImportResumeHandler(ctx);
  const run = (kind: string, storedName: string, lastCheckpoint: unknown) =>
    handler!(
      {
        id: "j1",
        caseId: "c1",
        kind: "import",
        parameters: {
          kind,
          storedName,
          sequence: 3,
          importedAt: "2026-09-21T12:00:00.000Z",
          minSeverity: null,
          streaming: false,
        },
        lastCheckpoint,
      },
      new AbortController().signal,
    );
  const base = () => dispatchImport.mock.calls.at(-1)![3];
  return { run, base, dispatchImport, checkpoint };
}

const checkpointWith = (cursor: unknown, done = 3) => ({
  sequence: 4,
  at: "2026-09-21T12:01:00.000Z",
  progress: { done, total: 9 },
  ...(cursor !== undefined ? { cursor } : {}),
});

describe("import resume reads the item cursor (#3293)", () => {
  it("hands a CSV job's saved cursor to the extraction, with no batch number", async () => {
    const h = await harness();
    await h.run("csv", "0003_edr.csv", checkpointWith(CURSOR));
    expect(h.base().resumeFrom).toEqual(CURSOR);
    expect(h.base().startBatch).toBeUndefined();
  });

  it("a resumed job keeps checkpointing the cursor, so a second interruption resumes correctly", async () => {
    const h = await harness();
    await h.run("csv", "0003_edr.csv", checkpointWith(CURSOR));
    const written = h.checkpoint.mock.calls.map((c) => c[1]).find((i) => i.cursor);
    expect(written?.cursor).toMatchObject({ batchesDone: 4, itemsDone: 130 });
  });

  it("a job saved before the fix (no cursor) keeps the batch-number resume", async () => {
    const h = await harness();
    await h.run("csv", "0003_edr.csv", checkpointWith(undefined, 3));
    expect(h.base().startBatch).toBe(3);
    expect(h.base().resumeFrom).toBeUndefined();
  });

  it("refuses a cursor that claims the format but cannot be read, before dispatching", async () => {
    const h = await harness();
    const broken = { format: "import-items-v1", batchesDone: 3, itemsDone: 96 }; // no fingerprint
    await expect(h.run("csv", "0003_edr.csv", checkpointWith(broken))).rejects.toThrow(/start a new import/);
    expect(h.dispatchImport).not.toHaveBeenCalled();
  });

  it("never applies a cursor to a non-AI kind", async () => {
    const h = await harness();
    await h.run("chainsaw", "0007_chainsaw.json", checkpointWith(CURSOR, 1));
    expect(h.base().resumeFrom).toBeUndefined();
    expect(h.base().startBatch).toBe(1);
  });
});

describe("unified Import job tracking writes the cursor (#3293)", () => {
  const tracked = (kind: string) => {
    const checkpoint = vi.fn(async (_id: string, _input: Record<string, unknown>) => {});
    const job = { jobId: "j1", ready: Promise.resolve() } as unknown as RegisteredJob;
    const t = createImportJobTracking({ checkpoint } as unknown as JobManager, job, kind, () => {});
    return { t, checkpoint };
  };

  it("marks a CSV/log job as cursor-based before its first batch", async () => {
    const { t, checkpoint } = tracked("log");
    await t.start();
    expect(checkpoint.mock.calls[0][1].cursor).toEqual(IMPORT_ITEM_CURSOR_START);
  });

  it("leaves other kinds without a cursor", async () => {
    const { t, checkpoint } = tracked("chainsaw");
    await t.start();
    await t.onProgress(1, 1);
    expect(checkpoint.mock.calls.every((c) => c[1].cursor === undefined)).toBe(true);
  });

  it("stores each batch's cursor with its checkpoint, intact through the ledger sanitiser", async () => {
    const { t, checkpoint } = tracked("csv");
    await t.onProgress(3, 9, CURSOR);
    const stored = sanitizeManifestValue(checkpoint.mock.calls[0][1].cursor as never);
    expect(importItemCursorSchema.parse(stored)).toEqual(CURSOR);
  });
});
