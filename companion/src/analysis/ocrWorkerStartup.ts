import { dirname, join } from "node:path";
import { isSeaRuntime } from "../serverAssets.js";

/**
 * Time-bounded Tesseract worker start-up (#3125).
 *
 * tesseract.js 5.x `createWorker()` spawns a worker thread, then loads the language data and
 * initialises. When the language load or initialise step fails, the library calls our
 * `errorHandler` but the promise `createWorker()` returned NEVER settles (its start-up chain ends
 * in `.catch(() => {})` and only a failed `load` rejects it). Awaiting it hung the AI call, and the
 * thread — whose handle only arrives on the never-resolved object — kept the process alive.
 *
 * So start-up is a race: ready, a start-up error, or the deadline. On error or deadline the raw
 * thread is terminated and the call rejects with an `OcrStartupError`, which the provider call turns
 * into its usual fail-closed "OCR could not read the screenshot" (nothing is sent).
 */

/** Generous: a first run without a bundled model downloads eng.traineddata before it is ready. */
export const OCR_STARTUP_TIMEOUT_MS = 120_000;

/** The OCR engine never became ready, so nothing could be read or redacted. */
export class OcrStartupError extends Error {
  /** `reason` reads after "OCR engine did not start" — ": <cause>" or " within 120s". */
  constructor(reason: string) {
    super(`OCR engine did not start${reason}`);
    this.name = "OcrStartupError";
  }
}

/**
 * Generous: a large screenshot on a slow machine can take minutes to read (#3145). Without a
 * bound, a stalled recognize hung the AI call, the anonymized export and an OCR-index slot.
 */
export const OCR_RECOGNIZE_TIMEOUT_MS = 300_000;

/** The worker started but did not finish reading the screenshot in time; it was terminated. */
export class OcrTimeoutError extends Error {
  constructor(timeoutMs: number) {
    super(`OCR did not finish reading the screenshot within ${formatDuration(timeoutMs)}`);
    this.name = "OcrTimeoutError";
  }
}

/** A started worker's recognize/terminate surface (tesseract.js Worker, loosely typed). */
export interface OcrWorker {
  recognize(image: Buffer): Promise<{ data: { words?: unknown[] } }>;
  terminate(): Promise<unknown>;
}

/** The raw worker thread, available before the worker is ready. */
export interface OcrThread {
  terminate(): unknown;
  /** A node Worker emits "error" when its script cannot load; unheard, that kills the process. */
  on?(event: "error", listener: (err: unknown) => void): unknown;
}

/** One start-up attempt: the readiness promise plus the thread it spawned, if it was captured. */
export interface StartedOcrWorker {
  ready: Promise<OcrWorker>;
  thread: OcrThread | undefined;
}

/** Starts one worker. `onStartupError` is wired as tesseract's errorHandler for the worker's life. */
export type OcrWorkerStarter = (onStartupError: (detail: unknown) => void) => StartedOcrWorker;

/** Tesseract reports strings like "Error: ENOENT: …"; strip the prefix so the reason reads once. */
function describe(detail: unknown): string {
  const raw = detail instanceof Error ? detail.message : String(detail ?? "unknown error");
  return raw.replace(/^Error:\s*/, "").trim() || "unknown error";
}

function formatDuration(ms: number): string {
  return ms >= 1000 ? `${Math.round(ms / 1000)}s` : `${ms}ms`;
}

function terminateQuietly(thread: OcrThread | undefined): void {
  try {
    const result = thread?.terminate();
    if (result instanceof Promise) result.catch(() => {});
  } catch {
    /* already gone */
  }
}

/**
 * Start a worker within `timeoutMs` (the clock includes loading the library). Rejects with an
 * `OcrStartupError` on a reported start-up error, a rejected start-up, or the deadline, and reaps
 * the half-started thread. A worker that becomes ready after the deadline is terminated at once.
 */
export function startOcrWorkerWithin(
  loadStarter: () => Promise<OcrWorkerStarter>,
  timeoutMs: number,
): Promise<OcrWorker> {
  return new Promise<OcrWorker>((resolve, reject) => {
    let settled = false;
    let started: StartedOcrWorker | undefined;
    const fail = (reason: string): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      terminateQuietly(started?.thread);
      reject(new OcrStartupError(reason));
    };
    const timer = setTimeout(() => fail(` within ${formatDuration(timeoutMs)}`), timeoutMs);
    loadStarter().then(
      (starter) => {
        if (settled) return; // deadline passed while loading: never spawn a thread nobody awaits
        started = starter((d) => fail(`: ${describe(d)}`)); // no-op once ready: recognize() rejects itself
        // #3197: a thread that cannot start (missing worker script) emits "error". Listen for the
        // thread's whole life so it fails closed here, and a later error is never uncaught.
        started.thread?.on?.("error", (e) => fail(`: ${describe(e)}`));
        started.ready.then(
          (worker) => {
            if (settled) {
              worker.terminate().catch(() => {});
              return;
            }
            settled = true;
            clearTimeout(timer);
            resolve(worker);
          },
          (e: unknown) => fail(`: ${describe(e)}`),
        );
      },
      (e: unknown) => fail(`: ${describe(e)}`),
    );
  });
}

type RecognizeResult = Awaited<ReturnType<OcrWorker["recognize"]>>;

/**
 * Run `worker.recognize` within `timeoutMs` (#3145). On the deadline the worker is terminated
 * (not awaited: tesseract kills the busy thread directly) and the call rejects with an
 * `OcrTimeoutError`. A recognize that settles after the deadline is ignored. On the normal path
 * the caller still owns terminating the worker.
 */
export function recognizeWithin(
  worker: OcrWorker,
  image: Buffer,
  timeoutMs: number,
): Promise<RecognizeResult> {
  return new Promise<RecognizeResult>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      worker.terminate().catch(() => {});
      reject(new OcrTimeoutError(timeoutMs));
    }, timeoutMs);
    worker.recognize(image).then(
      (result) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(result);
      },
      (e: unknown) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(e instanceof Error ? e : new Error(describe(e)));
      },
    );
  });
}

// ── The real tesseract.js binding ────────────────────────────────────────────────────────────────

/** Where tesseract.js reads its language data — see `tesseractDataOptions` in ocrRedact.ts. */
export type TesseractDataOptions = Record<string, unknown>;

interface SpawnCapture {
  armed: boolean;
  thread: OcrThread | undefined;
}

const capture: SpawnCapture = { armed: false, thread: undefined };
const CAPTURE_MARK = Symbol.for("dfir.ocr.spawnCapture");
let captureWarned = false;

/**
 * tesseract.js gives no handle to the thread until the worker is ready. Its createWorker module
 * takes `spawnWorker` from `./worker/node` when it first loads and calls it synchronously, before
 * its first await. Wrapping that export (before tesseract.js loads) lets the starter read the
 * spawned thread right after calling createWorker. If tesseract.js was loaded first the wrap
 * misses; start-up is still bounded and fails closed, only the thread is not reaped. The same holds
 * when the private adapter module cannot be loaded at all (a tesseract.js upgrade moved it, #3153):
 * capture is best-effort, so OCR keeps working and a warning says the thread will not be reaped.
 */
async function installSpawnCapture(): Promise<void> {
  let ns: { default?: Record<string | symbol, unknown> } & Record<string | symbol, unknown>;
  try {
    ns = await import("tesseract.js/src/worker/node/index.js");
  } catch (e: unknown) {
    if (captureWarned) return; // runs on every start-up: say it once per process
    captureWarned = true;
    console.warn(
      `[ocr] thread capture unavailable (${describe(e)}); OCR still runs, but a worker that fails to start is not reaped.`,
    );
    return;
  }
  const impl = ns.default ?? ns;
  if (impl[CAPTURE_MARK] || typeof impl.spawnWorker !== "function") return;
  const original = impl.spawnWorker as (o: unknown) => OcrThread;
  impl.spawnWorker = (options: unknown) => {
    const thread = original(options);
    if (capture.armed) capture.thread = thread;
    return thread;
  };
  impl[CAPTURE_MARK] = true;
}

/**
 * In the portable (SEA) build tesseract.js's main-thread code is bundled, so its default worker
 * path (relative to `__dirname`) points nowhere. build-sea.mjs stages the worker tree into
 * `node_modules` next to the EXE; point the worker there (#3197). Elsewhere, keep the default.
 */
export function tesseractWorkerOptions(
  sea: boolean = isSeaRuntime(),
  execPath: string = process.execPath,
): { workerPath?: string } {
  if (!sea) return {};
  const workerTree = ["node_modules", "tesseract.js", "src", "worker-script", "node", "index.js"];
  return { workerPath: join(dirname(execPath), ...workerTree) };
}

/** Load tesseract.js and return a starter for `eng` workers reading from `dataOptions`. */
export async function loadTesseractStarter(dataOptions: TesseractDataOptions): Promise<OcrWorkerStarter> {
  await installSpawnCapture();
  const workerOptions = tesseractWorkerOptions();
  // tesseract.js is CommonJS: under ESM dynamic import `createWorker` is on the default export.
  const mod = await import("tesseract.js");
  const createWorker = mod.default?.createWorker ?? mod.createWorker;
  return (onStartupError) => {
    capture.armed = true;
    capture.thread = undefined;
    try {
      // errorHandler goes in the OPTIONS (3rd) arg, not config (4th, postMessaged → DataCloneError).
      // Without it a worker-side abort throws uncaught on the message loop and kills the server.
      const options = { ...dataOptions, ...workerOptions, errorHandler: onStartupError };
      const ready = createWorker("eng", 1, options);
      return { ready: ready, thread: capture.thread };
    } finally {
      capture.armed = false;
      capture.thread = undefined;
    }
  };
}
