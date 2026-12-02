import { describe, it, expect, afterEach, vi } from "vitest";
import { EventEmitter } from "node:events";
import { TesseractOcrRunner } from "../../src/analysis/ocrRedact.js";
import {
  OcrCrashLatch,
  OcrTimeoutError,
  OcrWorkerCrashError,
  recognizeWithin,
  type OcrThread,
  type OcrWorker,
  type OcrWorkerStarter,
} from "../../src/analysis/ocrWorkerStartup.js";

// #3258: tesseract.js rejects a recognize job only when the worker posts a "reject" message. A
// worker thread that dies mid-read (crash, abort, process.exit) posts nothing, so the read waited
// for the 5-minute deadline. The thread's "error"/"exit" now fail the in-flight read at once.

type CrashThread = EventEmitter & OcrThread & { terminated: number };

function crashThread(): CrashThread {
  const t = Object.assign(new EventEmitter(), { terminated: 0 }) as CrashThread;
  t.terminate = () => {
    t.terminated += 1;
    t.emit("exit", 1); // a terminated node Worker emits "exit" too: our own stop is not a crash
  };
  return t;
}

/** A ready worker whose recognize() never settles until `settle` is called. */
function stalledWorker(): OcrWorker & { terminated: number; started: number; settle: () => void } {
  let finish: (v: { data: { words?: unknown[] } }) => void = () => {};
  const w = {
    terminated: 0,
    started: 0,
    recognize: () => {
      w.started += 1;
      return new Promise<{ data: { words?: unknown[] } }>((r) => (finish = r));
    },
    terminate: async () => {
      w.terminated += 1;
    },
    settle: () => finish({ data: { words: [] } }),
  };
  return w;
}

const starterFor =
  (worker: OcrWorker, thread: OcrThread): OcrWorkerStarter =>
  () => ({ ready: Promise.resolve(worker), thread });

const runnerWith = (starter: OcrWorkerStarter, recognizeTimeoutMs = 60_000) =>
  new TesseractOcrRunner({ startupTimeoutMs: 10_000, recognizeTimeoutMs, loadStarter: async () => starter });

const tick = () => new Promise((r) => setTimeout(r, 0));

async function untilReading(worker: { started: number }): Promise<void> {
  for (let i = 0; i < 50 && worker.started === 0; i += 1) await tick();
}

describe("OCR worker crash during recognize (#3258)", () => {
  afterEach(() => vi.useRealTimers());

  it("rejects at once with OcrWorkerCrashError when the thread emits error mid-read", async () => {
    const worker = stalledWorker();
    const thread = crashThread();
    const started = Date.now();
    const pending = runnerWith(starterFor(worker, thread))
      .recognize(Buffer.from("png"))
      .catch((e: unknown) => e);
    await untilReading(worker);
    thread.emit("error", new Error("boom"));
    const err = await pending;
    expect(Date.now() - started).toBeLessThan(2_000);
    expect(err).toBeInstanceOf(OcrWorkerCrashError);
    expect(err).not.toBeInstanceOf(OcrTimeoutError);
    expect((err as Error).name).toBe("OcrWorkerCrashError");
    expect((err as Error).message).toMatch(/OCR engine stopped while reading the screenshot: boom/);
    expect(worker.terminated).toBe(1);
  });

  it("rejects at once when the thread exits without an error", async () => {
    const worker = stalledWorker();
    const thread = crashThread();
    const pending = runnerWith(starterFor(worker, thread))
      .recognize(Buffer.from("png"))
      .catch((e: unknown) => e);
    await untilReading(worker);
    thread.emit("exit", 134);
    const err = await pending;
    expect(err).toBeInstanceOf(OcrWorkerCrashError);
    expect((err as Error).message).toMatch(/exited with code 134/);
    expect(worker.terminated).toBe(1);
  });

  it("a crash after ready but before the read starts fails the read at once", async () => {
    const worker = stalledWorker();
    const latch = new OcrCrashLatch();
    latch.record(new Error("exited with code 1"));
    const err = await recognizeWithin(worker, Buffer.from("png"), 60_000, latch).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrWorkerCrashError);
    expect((err as Error).message).toMatch(/exited with code 1/);
    expect(worker.started).toBe(0); // never handed to the dead thread
    expect(worker.terminated).toBe(1);
  });

  it("the latch ignores a stop once it is marked stopping", () => {
    const latch = new OcrCrashLatch();
    const seen: Error[] = [];
    latch.onCrash((e) => seen.push(e));
    latch.markStopping();
    latch.record(new Error("exited with code 1"));
    expect(latch.crashed()).toBeUndefined();
    expect(seen).toEqual([]);
  });

  it("a crash after the read already finished throws nothing and leaves no unhandled rejection", async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (e: unknown): void => {
      unhandled.push(e);
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const thread = Object.assign(new EventEmitter(), { terminated: 0 }) as CrashThread;
      thread.terminate = () => {
        thread.terminated += 1;
      };
      const worker = {
        terminated: 0,
        recognize: async () => ({ data: { words: [] } }),
        terminate: async () => {
          worker.terminated += 1;
        },
      };
      await expect(runnerWith(starterFor(worker, thread)).recognize(Buffer.from("png"))).resolves.toEqual([]);
      expect(() => thread.emit("error", new Error("late"))).not.toThrow();
      expect(() => thread.emit("exit", 1)).not.toThrow();
      await new Promise((r) => setTimeout(r, 20));
      expect(unhandled).toEqual([]);
      expect(worker.terminated).toBe(1);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("the normal path's own terminate (and the exit it causes) is not a crash", async () => {
    const thread = crashThread();
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const warns = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const worker = {
        terminated: 0,
        recognize: async () => ({ data: { words: [] } }),
        terminate: async () => {
          worker.terminated += 1;
          thread.emit("exit", 0);
        },
      };
      await expect(runnerWith(starterFor(worker, thread)).recognize(Buffer.from("png"))).resolves.toEqual([]);
      expect(worker.terminated).toBe(1);
      expect(errors).not.toHaveBeenCalled();
      expect(warns).not.toHaveBeenCalled();
    } finally {
      errors.mockRestore();
      warns.mockRestore();
    }
  });

  it("the timeout path's own terminate is not reported as a crash", async () => {
    const worker = stalledWorker();
    const thread = crashThread();
    const original = worker.terminate;
    worker.terminate = async () => {
      await original();
      thread.emit("exit", 1);
    };
    const err = await runnerWith(starterFor(worker, thread), 30)
      .recognize(Buffer.from("png"))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OcrTimeoutError);
    expect(worker.terminated).toBe(1);
  });
});
