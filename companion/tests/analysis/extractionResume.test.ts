// #3293: an interrupted AI-triaged import resumed from a saved BATCH NUMBER. Batch boundaries depend on
// the token budget (prompt + state summary + DFIR_AI_* limits), so the same number pointed at other
// rows on resume: rows ran twice, or were never sent to the AI at all. The checkpoint now carries the
// item offset plus a fingerprint of the item list; a resume re-batches only what is left.
//
// Synthetic, EDR-shaped rows of ~0.8–2 KB at a 32k context make the import budget-bound, which is the
// only case where the boundaries move. Shifting DFIR_AI_MAX_TOKENS by 1,000 between the first run and
// the resume shifts the input budget by exactly 1,000 tokens through the real remainingBudget.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import {
  IMPORT_ITEM_CURSOR_START,
  importItemCursorSchema,
  type ImportItemCursor,
} from "../../src/analysis/importItemCursor.js";

const DELTA = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "ok",
});

const ENV_KEYS = ["DFIR_AI_CONTEXT_TOKENS", "DFIR_AI_MAX_TOKENS", "DFIR_LOG_MAX_TEMPLATES"] as const;
const savedEnv: Record<string, string | undefined> = {};

let stateStore: StateStore;

beforeEach(async () => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  process.env.DFIR_AI_CONTEXT_TOKENS = "32000";
  process.env.DFIR_AI_MAX_TOKENS = "16000";
  delete process.env.DFIR_LOG_MAX_TEMPLATES;
  const root = await mkdtemp(join(tmpdir(), "dfir-extract-resume-"));
  const caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  stateStore = new StateStore(caseStore);
});

afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

/** A provider that records which item markers each batch prompt carried. */
function recorder(marker: RegExp) {
  const sent: string[] = [];
  const provider: AIProvider = {
    name: "rec",
    model: "m",
    async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
      sent.push(...[...req.userPrompt.matchAll(marker)].map((m) => m[0]));
      return { rawText: DELTA };
    },
  };
  return { provider, sent };
}

function pipelineFor(provider: AIProvider) {
  return new AnalysisPipeline({
    provider,
    stateStore,
    backoffMs: 0,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
}

/** Deterministic pseudo-random width in [lo, hi). */
const width = (i: number, lo: number, hi: number): number => lo + ((i * 7919) % (hi - lo));

function edrCsv(rows: number): string {
  const lines = ["Timestamp,Host,User,CommandLine"];
  for (let i = 0; i < rows; i++) {
    const id = `ROW${String(i).padStart(5, "0")}`;
    const cmd = `powershell.exe -nop -w hidden -enc ${"QQBBAEEA".repeat(Math.ceil(width(i, 800, 2000) / 8))}`;
    lines.push(
      `2026-05-28T10:${String(i % 60).padStart(2, "0")}:00Z,WKS-${String(i % 40).padStart(2, "0")},CORP\\svc,"${id} ${cmd}"`,
    );
  }
  return lines.join("\n") + "\n";
}

const letters = (n: number): string => {
  let s = "";
  let v = n;
  do {
    s = String.fromCharCode(97 + (v % 26)) + s;
    v = Math.floor(v / 26);
  } while (v > 0);
  return s;
};

/** Distinct log patterns (no digits in the varying part, so each line is its own template). */
function sshLog(patterns: number): string {
  const out: string[] = [];
  for (let i = 0; i < patterns; i++) {
    const tag = `PAT${letters(i)}Q`;
    const pad = "z".repeat(width(i, 800, 2000));
    out.push(`2026-05-28T10:00:00Z sshd[42]: ${tag} session event ${pad}`);
  }
  return out.join("\n") + "\n";
}

const ROW = /ROW\d{5}/g;
const PAT = /PAT[a-z]+Q/g;
const opts = { label: "0001_edr.csv", idPrefix: "1", importedAt: "2026-05-28T12:00:00.000Z" };

/** Run until `stopAfter` batches are committed (cancel between batches); return the saved cursor. */
async function interruptedRun(
  run: (p: AnalysisPipeline, o: Record<string, unknown>) => Promise<unknown>,
  marker: RegExp,
  stopAfter: number,
) {
  const rec = recorder(marker);
  const ac = new AbortController();
  let cursor: ImportItemCursor | undefined;
  let lastDone = 0;
  await run(pipelineFor(rec.provider), {
    ...opts,
    signal: ac.signal,
    resumeFrom: IMPORT_ITEM_CURSOR_START,
    onProgress: (done: number, _total: number, c?: ImportItemCursor) => {
      lastDone = done;
      cursor = c;
      if (done === stopAfter) ac.abort();
    },
  });
  return { sent: rec.sent, cursor, lastDone };
}

async function fullRun(
  run: (p: AnalysisPipeline, o: Record<string, unknown>) => Promise<unknown>,
  marker: RegExp,
) {
  const rec = recorder(marker);
  await run(pipelineFor(rec.provider), { ...opts });
  return rec.sent;
}

const csvRun = (text: string) => (p: AnalysisPipeline, o: Record<string, unknown>) =>
  p.analyzeCsv("c1", text, o as never);
const logRun = (text: string) => (p: AnalysisPipeline, o: Record<string, unknown>) =>
  p.analyzeLog("c1", text, o as never);

describe("AI-triaged import resumes from the committed item, not the batch number (#3293)", () => {
  const csv = edrCsv(300);

  it.each([
    ["smaller budget on resume (used to repeat rows)", "17000"],
    ["larger budget on resume (used to skip rows)", "15000"],
  ])("CSV: %s sends every row exactly once", async (_name, resumeMaxTokens) => {
    const clean = await fullRun(csvRun(csv), ROW);
    expect(clean).toHaveLength(300);

    const first = await interruptedRun(csvRun(csv), ROW, 3);
    expect(first.lastDone).toBe(3);
    const cursor = importItemCursorSchema.parse(first.cursor);
    expect(cursor.itemsDone).toBe(first.sent.length);
    expect(cursor.batchesDone).toBe(3);

    process.env.DFIR_AI_MAX_TOKENS = resumeMaxTokens;
    const rec = recorder(ROW);
    const progress: number[] = [];
    await pipelineFor(rec.provider).analyzeCsv("c1", csv, {
      ...opts,
      resumeFrom: cursor,
      onProgress: (done) => {
        progress.push(done);
      },
    });
    expect([...first.sent, ...rec.sent]).toEqual(clean);
    expect(progress[0]).toBe(4); // batch numbering continues after the committed batches
  });

  it("a stop between saving a batch and saving its checkpoint repeats at most one batch", async () => {
    const clean = await fullRun(csvRun(csv), ROW);
    const rec1 = recorder(ROW);
    let saved: ImportItemCursor | undefined;
    const perBatch: number[] = [];
    await expect(
      pipelineFor(rec1.provider).analyzeCsv("c1", csv, {
        ...opts,
        resumeFrom: IMPORT_ITEM_CURSOR_START,
        onProgress: (done, _total, c) => {
          perBatch.push(rec1.sent.length);
          if (done === 3) throw new Error("process died before the checkpoint flushed");
          saved = c;
        },
      }),
    ).rejects.toThrow(/process died/);
    // Batch 3 is in the case, but the checkpoint still says batch 2.
    expect(saved?.itemsDone).toBe(perBatch[1]);

    process.env.DFIR_AI_MAX_TOKENS = "15000";
    const rec2 = recorder(ROW);
    await pipelineFor(rec2.provider).analyzeCsv("c1", csv, { ...opts, resumeFrom: saved! });
    const all = [...rec1.sent, ...rec2.sent];
    expect(new Set(all)).toEqual(new Set(clean)); // nothing skipped
    const repeated = all.length - clean.length;
    expect(repeated).toBe(perBatch[2] - perBatch[1]); // only the one uncheckpointed batch
  });

  it("the start marker (nothing committed) resumes from the first row", async () => {
    const clean = await fullRun(csvRun(csv), ROW);
    const rec = recorder(ROW);
    await pipelineFor(rec.provider).analyzeCsv("c1", csv, { ...opts, resumeFrom: IMPORT_ITEM_CURSOR_START });
    expect(rec.sent).toEqual(clean);
  });

  it("log: patterns are resumed by pattern offset under a changed budget", async () => {
    const log = sshLog(300);
    const clean = await fullRun(logRun(log), PAT);
    expect(clean).toHaveLength(300);
    const first = await interruptedRun(logRun(log), PAT, 3);
    process.env.DFIR_AI_MAX_TOKENS = "15000";
    const rec = recorder(PAT);
    await pipelineFor(rec.provider).analyzeLog("c1", log, { ...opts, resumeFrom: first.cursor! });
    expect([...first.sent, ...rec.sent]).toEqual(clean);
  });

  it("refuses a resume whose pattern list changed, before any AI call", async () => {
    const log = sshLog(300);
    const first = await interruptedRun(logRun(log), PAT, 3);
    process.env.DFIR_LOG_MAX_TEMPLATES = "250"; // the aggregation now keeps a different list
    const rec = recorder(PAT);
    await expect(
      pipelineFor(rec.provider).analyzeLog("c1", log, { ...opts, resumeFrom: first.cursor! }),
    ).rejects.toThrow(/no longer matches this file's rows\/patterns.*start a new import/);
    expect(rec.sent).toHaveLength(0);
  });

  // The defect itself, kept as a characterisation of the legacy path: a batch number re-planned under
  // another budget points at other rows.
  it.each([
    ["repeats rows", "17000", (first: string[], rest: string[]) => rest[0] < first.at(-1)!],
    [
      "skips rows",
      "15000",
      (first: string[], rest: string[]) => rest[0] > `ROW${String(first.length).padStart(5, "0")}`,
    ],
  ])("the legacy batch-number resume %s when the budget moved", async (_n, maxTokens, wrong) => {
    const first = await interruptedRun(csvRun(csv), ROW, 3);
    process.env.DFIR_AI_MAX_TOKENS = maxTokens;
    const rec = recorder(ROW);
    await pipelineFor(rec.provider).analyzeCsv("c1", csv, { ...opts, startBatch: 3 });
    expect(wrong(first.sent, rec.sent)).toBe(true);
  });

  it("a job saved before the fix keeps the batch-number resume", async () => {
    const clean = await fullRun(csvRun(csv), ROW);
    const first = await interruptedRun(csvRun(csv), ROW, 3);
    const rec = recorder(ROW);
    // Same budget, no cursor: batch 3 of a fresh plan, exactly as before #3293.
    await pipelineFor(rec.provider).analyzeCsv("c1", csv, { ...opts, startBatch: 3 });
    expect([...first.sent, ...rec.sent]).toEqual(clean);
  });
});
