import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TesseractOcrRunner } from "../../src/analysis/ocrRedact.js";
import {
  loadTesseractStarter,
  OcrStartupError,
  type OcrThread,
} from "../../src/analysis/ocrWorkerStartup.js";

// #3125 against the REAL tesseract.js: with no language data, createWorker() reports the load
// error but its promise never settles. The runner must reject within the bound AND reap the
// worker thread (a live thread kept `npm run reanalyze` from exiting). This is the test that
// breaks if a tesseract.js upgrade changes how the thread handle is captured.
// Kept in its own file: the capture must be installed before tesseract.js first loads.

describe("TesseractOcrRunner with real tesseract.js and no language data", () => {
  it("rejects with the load error and terminates the worker thread", async () => {
    const emptyLangDir = await mkdtemp(join(tmpdir(), "dfir-ocr-nolang-"));
    const dataOptions = { langPath: emptyLangDir, gzip: false as const, cacheMethod: "none" as const };
    const threads: OcrThread[] = [];
    const runner = new TesseractOcrRunner({
      startupTimeoutMs: 20_000,
      dataOptions,
      loadStarter: async (opts) => {
        const start = await loadTesseractStarter(opts);
        return (onStartupError) => {
          const started = start(onStartupError);
          if (started.thread) threads.push(started.thread);
          return started;
        };
      },
    });

    const err = await runner.recognize(Buffer.from("png")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrStartupError);
    expect((err as Error).message).toMatch(/eng\.traineddata/);

    expect(threads).toHaveLength(1);
    const thread = threads[0] as OcrThread & { threadId: number };
    // A terminated worker_threads Worker reports threadId -1.
    await expect.poll(() => thread.threadId, { timeout: 5_000 }).toBe(-1);
  }, 30_000);
});
