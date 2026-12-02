import { describe, it, expect, afterEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EventEmitter } from "node:events";
import sharp from "sharp";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { OcrRedactionError, TesseractOcrRunner } from "../../src/analysis/ocrRedact.js";
import {
  OCR_RECOGNIZE_TIMEOUT_MS,
  OcrStartupError,
  OcrTimeoutError,
  tesseractWorkerOptions,
  type OcrThread,
  type OcrWorker,
  type OcrWorkerStarter,
} from "../../src/analysis/ocrWorkerStartup.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import type { CaptureMetadata } from "../../src/types.js";

// #3125: tesseract.js can report a language-load failure through errorHandler while the promise
// createWorker() returned never settles. Start-up must be time-bounded, the half-started thread
// reaped, and the call fail closed with a readable reason. No real Tesseract here — the starter
// is faked; ocrStartupRealTesseract.test.ts drives the real library.

interface FakeThread extends OcrThread {
  terminated: number;
}

function fakeThread(): FakeThread {
  const t = {
    terminated: 0,
    terminate: () => {
      t.terminated += 1;
    },
  };
  return t;
}

function readyWorker(): OcrWorker & { terminated: number } {
  const w = {
    terminated: 0,
    recognize: async () => ({ data: { words: [] } }),
    terminate: async () => {
      w.terminated += 1;
    },
  };
  return w;
}

/** A starter whose worker never becomes ready; `reportError` simulates tesseract's errorHandler. */
function stuckStarter(thread: FakeThread, reportError?: unknown): OcrWorkerStarter {
  return (onStartupError) => {
    if (reportError !== undefined) setTimeout(() => onStartupError(reportError), 5);
    return { ready: new Promise<OcrWorker>(() => {}), thread };
  };
}

const runnerWith = (starter: OcrWorkerStarter, startupTimeoutMs = 10_000, recognizeTimeoutMs?: number) =>
  new TesseractOcrRunner({ startupTimeoutMs, recognizeTimeoutMs, loadStarter: async () => starter });

/** A ready worker whose recognize() never settles until `settle` is called (a stalled WASM read). */
function stalledWorker(): OcrWorker & { terminated: number; settle: () => void } {
  let finish: (v: { data: { words?: unknown[] } }) => void = () => {};
  const w = {
    terminated: 0,
    recognize: () => new Promise<{ data: { words?: unknown[] } }>((r) => (finish = r)),
    terminate: async () => {
      w.terminated += 1;
    },
    settle: () => finish({ data: { words: [] } }),
  };
  return w;
}

const readyStarter =
  (worker: OcrWorker): OcrWorkerStarter =>
  () => ({ ready: Promise.resolve(worker), thread: fakeThread() });

describe("TesseractOcrRunner start-up bound (#3125)", () => {
  afterEach(() => vi.useRealTimers());

  it("fails fast with the reported reason when the worker reports a start-up error", async () => {
    const thread = fakeThread();
    const runner = runnerWith(
      stuckStarter(thread, "Error: ENOENT: no such file or directory, open '/x/eng.traineddata'"),
    );
    const started = Date.now();
    const err = await runner.recognize(Buffer.from("png")).catch((e: unknown) => e);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(err).toBeInstanceOf(OcrStartupError);
    expect((err as Error).message).toMatch(/OCR engine did not start/);
    expect((err as Error).message).toMatch(/eng\.traineddata/);
    expect((err as Error).message).not.toMatch(/Error: Error/);
    expect(thread.terminated).toBe(1); // the half-started thread is reaped
  });

  it("gives up after the start-up timeout when the worker never answers", async () => {
    const thread = fakeThread();
    const err = await runnerWith(stuckStarter(thread), 50)
      .recognize(Buffer.from("png"))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrStartupError);
    expect((err as Error).message).toMatch(/did not start within/);
    expect(thread.terminated).toBe(1);
  });

  it("turns a non-Error rejection from start-up into a readable Error", async () => {
    const starter: OcrWorkerStarter = () => ({
      // tesseract.js rejects with a bare string, which is exactly what this guards against.
      // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
      ready: Promise.reject("initialization failed"),
      thread: fakeThread(),
    });
    const err = await runnerWith(starter)
      .recognize(Buffer.from("png"))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrStartupError);
    expect((err as Error).message).toMatch(/initialization failed/);
  });

  it("terminates a worker that becomes ready only after the runner gave up", async () => {
    const late = readyWorker();
    let release: (w: OcrWorker) => void = () => {};
    const starter: OcrWorkerStarter = () => ({
      ready: new Promise<OcrWorker>((r) => (release = r)),
      thread: fakeThread(),
    });
    await expect(runnerWith(starter, 20).recognize(Buffer.from("png"))).rejects.toBeInstanceOf(
      OcrStartupError,
    );
    release(late);
    await new Promise((r) => setTimeout(r, 10));
    expect(late.terminated).toBe(1);
  });

  it("does not spawn a worker when the library finished loading after the deadline", async () => {
    let spawned = 0;
    const starter: OcrWorkerStarter = () => {
      spawned += 1;
      return { ready: Promise.resolve(readyWorker()), thread: fakeThread() };
    };
    const runner = new TesseractOcrRunner({
      startupTimeoutMs: 20,
      loadStarter: () => new Promise((r) => setTimeout(() => r(starter), 80)),
    });
    await expect(runner.recognize(Buffer.from("png"))).rejects.toBeInstanceOf(OcrStartupError);
    await new Promise((r) => setTimeout(r, 120));
    expect(spawned).toBe(0);
  });

  it("fails closed when the worker thread itself fails to start (#3197)", async () => {
    // A missing worker script (the portable build before #3197) makes the Worker emit "error".
    // With no listener, EventEmitter throws it uncaught and the server exits.
    const thread = Object.assign(new EventEmitter(), { terminated: 0 }) as EventEmitter & FakeThread;
    thread.terminate = () => {
      thread.terminated += 1;
    };
    const starter: OcrWorkerStarter = () => {
      setTimeout(
        () => thread.emit("error", new Error("Cannot find module '/x/worker-script/node/index.js'")),
        5,
      );
      return { ready: new Promise<OcrWorker>(() => {}), thread };
    };
    const err = await runnerWith(starter)
      .recognize(Buffer.from("png"))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrStartupError);
    expect((err as Error).message).toMatch(/Cannot find module/);
    expect(thread.terminated).toBe(1);
    // A later error on the same dead thread is still caught, never uncaught.
    expect(() => thread.emit("error", new Error("again"))).not.toThrow();
  });

  it("an error reported after the worker is ready does not fail the start-up", async () => {
    const worker = readyWorker();
    let report: (d: unknown) => void = () => {};
    const starter: OcrWorkerStarter = (onStartupError) => {
      report = onStartupError;
      return { ready: Promise.resolve(worker), thread: fakeThread() };
    };
    await expect(runnerWith(starter).recognize(Buffer.from("png"))).resolves.toEqual([]);
    expect(() => report("Aborted()")).not.toThrow();
    expect(worker.terminated).toBe(1);
  });

  it("tries again on the next call after a failed start-up (no sticky failure)", async () => {
    let calls = 0;
    const starter: OcrWorkerStarter = (onStartupError) => {
      calls += 1;
      if (calls === 1) {
        setTimeout(() => onStartupError("load failed"), 1);
        return { ready: new Promise<OcrWorker>(() => {}), thread: fakeThread() };
      }
      return { ready: Promise.resolve(readyWorker()), thread: fakeThread() };
    };
    const runner = runnerWith(starter);
    await expect(runner.recognize(Buffer.from("png"))).rejects.toBeInstanceOf(OcrStartupError);
    await expect(runner.recognize(Buffer.from("png"))).resolves.toEqual([]);
  });
});

describe("tesseractWorkerOptions in the portable build (#3197)", () => {
  it("points the worker at the staged worker script next to the EXE", () => {
    const exe = join("/opt", "portable", "dfir-companion");
    expect(tesseractWorkerOptions(true, exe)).toEqual({
      workerPath: join(
        "/opt",
        "portable",
        "node_modules",
        "tesseract.js",
        "src",
        "worker-script",
        "node",
        "index.js",
      ),
    });
  });

  it("leaves tesseract.js's own default alone outside the portable build", () => {
    expect(tesseractWorkerOptions(false, "/usr/bin/node")).toEqual({});
  });
});

describe("TesseractOcrRunner recognize bound (#3145)", () => {
  it("defaults the recognize deadline to 300 seconds", () => {
    expect(OCR_RECOGNIZE_TIMEOUT_MS).toBe(300_000);
  });

  it("rejects with OcrTimeoutError and terminates the worker when recognize never settles", async () => {
    const worker = stalledWorker();
    const started = Date.now();
    const err = await runnerWith(readyStarter(worker), 10_000, 50)
      .recognize(Buffer.from("png"))
      .catch((e: unknown) => e);
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(err).toBeInstanceOf(OcrTimeoutError);
    expect(err).not.toBeInstanceOf(OcrStartupError);
    expect((err as Error).name).toBe("OcrTimeoutError");
    expect((err as Error).message).toMatch(/OCR did not finish reading the screenshot within 50ms/);
    expect(worker.terminated).toBe(1);
  });

  it("ignores a recognize that settles after the deadline", async () => {
    const worker = stalledWorker();
    const unhandled: unknown[] = [];
    const onUnhandled = (e: unknown): void => {
      unhandled.push(e);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      await expect(
        runnerWith(readyStarter(worker), 10_000, 20).recognize(Buffer.from("png")),
      ).rejects.toBeInstanceOf(OcrTimeoutError);
      worker.settle();
      await new Promise((r) => setTimeout(r, 20));
      expect(worker.terminated).toBe(1); // not terminated a second time
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("a normal recognize still returns the words and terminates the worker once", async () => {
    const worker = {
      terminated: 0,
      recognize: async () => ({
        data: { words: [{ text: " test-key ", confidence: 91, bbox: { x0: 1, y0: 2, x1: 11, y1: 7 } }] },
      }),
      terminate: async () => {
        worker.terminated += 1;
      },
    };
    const words = await runnerWith(readyStarter(worker), 10_000, 1_000).recognize(Buffer.from("png"));
    expect(words).toEqual([{ text: "test-key", confidence: 91, bbox: { x: 1, y: 2, w: 10, h: 5 } }]);
    expect(worker.terminated).toBe(1);
  });

  it("a recognize that rejects on its own still terminates the worker once", async () => {
    const worker = {
      terminated: 0,
      recognize: async () => {
        throw new Error("Aborted()");
      },
      terminate: async () => {
        worker.terminated += 1;
      },
    };
    await expect(
      runnerWith(readyStarter(worker), 10_000, 1_000).recognize(Buffer.from("png")),
    ).rejects.toThrow(/Aborted/);
    expect(worker.terminated).toBe(1);
  });
});

// ── Through the AI call: the call fails closed and says why, nothing reaches the model ──────────

class CapturingProvider implements AIProvider {
  readonly name = "capture";
  readonly model = "mock-model";
  calls = 0;
  async analyze(_req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.calls += 1;
    return { rawText: "{}" };
  }
}

function capture(seq: number): CaptureMetadata {
  return {
    caseId: "c1",
    sequenceNumber: seq,
    timestamp: `2026-05-28T10:0${seq}:00.000Z`,
    url: "https://example.com/vr",
    tabTitle: "VR",
    triggerType: "timer",
    contentHash: "0000000000000000",
    isDuplicate: false,
    screenshotFile: `00000${seq}_t.webp`,
  };
}

describe("analyzeWindow with an OCR engine that cannot start (#3125)", () => {
  it("rejects with the OCR message instead of hanging, and sends nothing", async () => {
    const png = (
      await sharp({ create: { width: 40, height: 20, channels: 3, background: "#fff" } })
        .png()
        .toBuffer()
    ).toString("base64");
    const root = await mkdtemp(join(tmpdir(), "dfir-ocrstart-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    await stateStore.save(emptyState("c1"));
    const provider = new CapturingProvider();

    // First screenshot's worker starts fine; the second one's never becomes ready.
    let n = 0;
    const starter: OcrWorkerStarter = () => {
      n += 1;
      return n === 1
        ? { ready: Promise.resolve(readyWorker()), thread: fakeThread() }
        : { ready: new Promise<OcrWorker>(() => {}), thread: fakeThread() };
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      anonStore: new AnonControlStore(cases), // anonymization defaults ON
      ocrRunner: runnerWith(starter, 50),
      imageLoader: async () => ({ base64: png, mimeType: "image/png" }),
    });

    const err = await pipeline.analyzeWindow("c1", [capture(1), capture(2)]).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrRedactionError);
    expect((err as OcrRedactionError).failedCount).toBe(1);
    expect((err as Error).message).toMatch(/not sent/i);
    expect((err as Error).message).toMatch(/OCR engine did not start within/);
    expect(provider.calls).toBe(0);
  });
});

describe("analyzeWindow with an OCR read that never finishes (#3145)", () => {
  it("rejects with the OCR message instead of hanging, and sends nothing", async () => {
    const png = (
      await sharp({ create: { width: 40, height: 20, channels: 3, background: "#fff" } })
        .png()
        .toBuffer()
    ).toString("base64");
    const root = await mkdtemp(join(tmpdir(), "dfir-ocrread-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    await stateStore.save(emptyState("c1"));
    const provider = new CapturingProvider();

    // First screenshot reads fine; the second one's recognize never settles.
    let n = 0;
    const starter: OcrWorkerStarter = () => {
      n += 1;
      const worker = n === 1 ? readyWorker() : stalledWorker();
      return { ready: Promise.resolve(worker), thread: fakeThread() };
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      anonStore: new AnonControlStore(cases),
      ocrRunner: runnerWith(starter, 10_000, 50),
      imageLoader: async () => ({ base64: png, mimeType: "image/png" }),
    });

    const err = await pipeline.analyzeWindow("c1", [capture(1), capture(2)]).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrRedactionError);
    expect((err as OcrRedactionError).failedCount).toBe(1);
    expect((err as Error).message).toMatch(/not sent/i);
    expect((err as Error).message).toMatch(/OCR did not finish reading the screenshot within/);
    expect(provider.calls).toBe(0);
  });
});
