import { describe, it, expect, vi, afterEach } from "vitest";
import type { OcrWorker } from "../../src/analysis/ocrWorkerStartup.js";

// #3153: the thread capture imports a private tesseract.js module. If that path is ever missing
// (a major upgrade moved it), OCR must keep working with the thread simply not captured, instead
// of every start-up failing. Own file: the mocks must be in place before the module first loads.

const fakeWorker: OcrWorker = {
  recognize: async () => ({ data: { words: [] } }),
  terminate: async () => undefined,
};

vi.mock("tesseract.js/src/worker/node/index.js", () => {
  throw new Error("Cannot find module 'tesseract.js/src/worker/node/index.js'");
});

vi.mock("tesseract.js", () => {
  const createWorker = vi.fn(() => Promise.resolve(fakeWorker));
  return { default: { createWorker }, createWorker };
});

describe("loadTesseractStarter when the private spawn module is missing (#3153)", () => {
  afterEach(() => vi.restoreAllMocks());

  it("still returns a working starter, warns once, and leaves the thread uncaptured", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { loadTesseractStarter } = await import("../../src/analysis/ocrWorkerStartup.js");

    const starter = await loadTesseractStarter({ langPath: "/nonexistent" });
    const started = starter(() => {});

    expect(started.thread).toBeUndefined();
    await expect(started.ready).resolves.toBe(fakeWorker);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]?.[0])).toMatch(/thread capture unavailable/i);

    await loadTesseractStarter({ langPath: "/nonexistent" }); // every start-up loads it again
    expect(warn).toHaveBeenCalledTimes(1); // but the warning is said once
  });
});
