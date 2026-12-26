import { existsSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isSeaRuntime } from "../serverAssets.js";
import { createAnonymizer } from "./anonymize.js";
import type { AnonPolicy, KnownEntities, CustomEntity } from "./anonymize.js";
import sharp from "sharp";
import { findLineHits } from "./ocrRedactLines.js";
import { SECRET_PLACEHOLDER } from "./anonSecrets.js";
import {
  OCR_RECOGNIZE_TIMEOUT_MS,
  OCR_STARTUP_TIMEOUT_MS,
  OcrTimeoutError,
  OcrWorkerCrashError,
  loadTesseractStarter,
  recognizeWithin,
  startOcrWorkerWithin,
  type OcrWorkerStarter,
  type TesseractDataOptions,
} from "./ocrWorkerStartup.js";

export interface OcrWord {
  text: string;
  bbox: { x: number; y: number; w: number; h: number };
  confidence: number; // 0–100
  /** Which OCR line the word is on. Words with no line id are judged alone. */
  line?: number;
}

/** Injectable OCR backend. Tests supply a mock; the real app uses TesseractOcrRunner. */
export interface OcrRunner {
  recognize(imageBuffer: Buffer): Promise<OcrWord[]>;
}

export const DEFAULT_CONFIDENCE_THRESHOLD = 60;

/**
 * OCR could not read a screenshot, so it could not be redacted (#1952). The call fails closed:
 * nothing is sent. The capture itself stays on disk; only its AI read stops. The same bytes fail
 * the same way on a retry, so the retry policy surfaces this on the first throw.
 */
export class OcrRedactionError extends Error {
  constructor(
    readonly failedCount: number,
    readonly detail: string,
  ) {
    super(
      `Screenshot not sent to the AI: OCR could not read ${failedCount} screenshot(s), so they ` +
        `could not be redacted (${detail}). Fix OCR, point vision at a local vision model, or ` +
        `turn anonymisation off for this case.`,
    );
    this.name = "OcrRedactionError";
  }
}

/** Outcome of one OCR-redact pass — the image plus what OCR saw, for logging/inspection. */
export interface OcrRedactResult {
  /** The redacted image, or the ORIGINAL buffer (same reference) when nothing was redacted. */
  buffer: Buffer;
  /** True when at least one black box was composited (the buffer differs from the input). */
  changed: boolean;
  /** Total words OCR read from the image (0 if OCR did not run, e.g. policy disabled). */
  wordCount: number;
  /** The words that were boxed — sensitive matches with a usable bounding box. A secret found by
   *  its line or key block has the secret placeholder as its text. */
  redactions: OcrWord[];
  /** Entities the anonymizer tokenized out of the OCR'd text, with their category — fed back into
   *  the case's auto-discovery list. Never includes one-way secrets. */
  discovered: CustomEntity[];
}

const hasArea = (bbox: OcrWord["bbox"]) => bbox.w > 0 && bbox.h > 0;

/** A box a little wider than OCR's: glyph edges stick out of it. Kept inside the image. */
function padded(box: OcrWord["bbox"], image: { width?: number; height?: number }): OcrWord["bbox"] {
  const pad = Math.ceil(box.h > 40 ? 6 : box.h / 4);
  const x = Math.max(0, box.x - pad);
  const y = Math.max(0, box.y - pad);
  return {
    x,
    y,
    w: Math.min(image.width ?? Infinity, box.x + box.w + pad) - x,
    h: Math.min(image.height ?? Infinity, box.y + box.h + pad) - y,
  };
}

/**
 * Return a copy of `imageBuffer` with opaque black rectangles composited over every
 * OCR word that the anonymizer would tokenize, and over what only shows when words are read
 * together (ocrRedactLines.ts), plus what OCR saw (for logging). The
 * returned `buffer` is the ORIGINAL buffer (same reference, no copy) when there is
 * nothing to redact — evidence-first invariant: the caller's original screenshot
 * buffer is never mutated.
 */
export async function ocrRedactImage(
  imageBuffer: Buffer,
  policy: AnonPolicy,
  known: KnownEntities,
  runner: OcrRunner,
  confidenceThreshold = DEFAULT_CONFIDENCE_THRESHOLD,
): Promise<OcrRedactResult> {
  const unchanged = (wordCount: number): OcrRedactResult => ({
    buffer: imageBuffer,
    changed: false,
    wordCount,
    redactions: [],
    discovered: [],
  });

  if (!policy.enabled) return unchanged(0);

  const words = await runner.recognize(imageBuffer);
  if (words.length === 0) return unchanged(0);

  const anon = createAnonymizer(policy, known);
  const alone = new Set(
    words.filter(
      (w) => w.confidence >= confidenceThreshold && w.text.trim().length > 0 && anon.apply(w.text) !== w.text,
    ),
  );
  // Unreadable size: no line is taken as wrapped at the edge, and nothing is clamped.
  const image: { width?: number; height?: number } = await sharp(imageBuffer)
    .metadata()
    .catch(() => ({}));
  const together = findLineHits(words, policy, known, image.width);
  // What the anonymizer tokenized out of this image — surfaced into the case's auto-discovery
  // list. Captured before the bbox filter so an entity is recorded even if it couldn't be drawn.
  const discovered = anon.discoveries();
  // A match with a zero-size bbox can't be drawn — exclude it from the boxes AND the count,
  // so `redactions` reflects exactly what was painted onto the image.
  const hit = words.filter((w) => (alone.has(w) || together.words.has(w)) && hasArea(w.bbox));
  const redactions = hit.map((w) => (together.secrets.has(w) ? { ...w, text: SECRET_PLACEHOLDER } : w));
  if (redactions.length === 0 && together.blocks.length === 0) {
    return { buffer: imageBuffer, changed: false, wordCount: words.length, redactions: [], discovered };
  }

  // What was found by reading words together is padded; a block, being many lines high, by the most.
  const boxes = [
    ...together.blocks.filter(hasArea).map((box) => padded(box, image)),
    ...hit.map((w) => (together.words.has(w) ? padded(w.bbox, image) : w.bbox)),
  ];
  const overlays = boxes.map((box) => ({
    input: Buffer.from(
      `<svg xmlns="http://www.w3.org/2000/svg" width="${box.w}" height="${box.h}">` +
        `<rect width="${box.w}" height="${box.h}" fill="black"/>` +
        `</svg>`,
    ),
    left: box.x,
    top: box.y,
  }));

  const buffer = await sharp(imageBuffer).composite(overlays).toBuffer();
  return { buffer, changed: true, wordCount: words.length, redactions, discovered };
}

/**
 * Where tesseract.js sources (and caches) `eng.traineddata`. Left unset, the library
 * caches into the WORKING DIRECTORY — which in the container is the deliberately
 * root-owned /app/companion (see Dockerfile), so every worker would silently fail to
 * cache and re-download the model. Resolution order: an explicit DFIR_OCR_CACHE wins;
 * else a checked-in model is read directly with caching off (no network, no writes) from
 * the first candidate that has it — the package root (`companion/`) or the repo root one
 * level up, since a source clone may keep it at either; else downloads cache under the OS
 * temp dir, never the cwd. `bundledDir` is the package root; its parent is the repo root.
 * It is resolved only after the DFIR_OCR_CACHE check (#3197): in the portable (SEA) build the
 * bundle is CommonJS, `import.meta.url` is empty, and the package root is the EXE's folder.
 */
export function tesseractDataOptions(
  env: Record<string, string | undefined> = process.env,
  bundledDir?: string,
): { langPath: string; gzip: false; cacheMethod: "none" } | { cachePath: string } {
  const explicit = env.DFIR_OCR_CACHE?.trim();
  if (explicit) {
    mkdirSync(explicit, { recursive: true });
    return { cachePath: explicit };
  }
  const root = bundledDir ?? defaultOcrPackageDir();
  for (const dir of [root, dirname(root)]) {
    if (existsSync(join(dir, "eng.traineddata"))) {
      return { langPath: dir, gzip: false, cacheMethod: "none" };
    }
  }
  const fallback = join(tmpdir(), "dfir-companion-ocr");
  mkdirSync(fallback, { recursive: true });
  return { cachePath: fallback };
}

/**
 * The package root (`companion/`) in tsx and tsc runs; the EXE's folder in the portable (SEA)
 * build, where `import.meta.url` is an empty stub in the CommonJS bundle (#3197).
 */
function defaultOcrPackageDir(): string {
  if (isSeaRuntime()) return dirname(process.execPath);
  try {
    return fileURLToPath(new URL("../..", import.meta.url));
  } catch {
    return dirname(process.execPath);
  }
}

/** Options for TesseractOcrRunner. All optional; tests inject a fake starter. */
export interface TesseractOcrRunnerOptions {
  /** How long a worker may take to become ready before the call fails closed (#3125). */
  startupTimeoutMs?: number;
  /** How long a started worker may take to read one screenshot before it is killed (#3145). */
  recognizeTimeoutMs?: number;
  /** Where tesseract.js reads eng.traineddata. Defaults to `tesseractDataOptions()` per call. */
  dataOptions?: TesseractDataOptions;
  /** Loads the library and returns a worker starter. Defaults to the real tesseract.js. */
  loadStarter?: (dataOptions: TesseractDataOptions) => Promise<OcrWorkerStarter>;
}

/**
 * Tesseract.js-backed OCR runner. The module is loaded via a dynamic import so the
 * heavy WASM payload is not pulled in at startup and tests can inject their own runner
 * without touching Tesseract at all.
 *
 * It uses the explicit worker lifecycle (create → recognize → terminate) with an `errorHandler`
 * (see `loadTesseractStarter`), so a WASM abort on a malformed image rejects `recognize()` instead
 * of throwing uncaught and killing the process. Worker start-up is time-bounded (#3125): a worker
 * that reports a start-up error or never becomes ready is terminated and the call rejects, so the
 * AI call fails closed with a reason instead of hanging. Recognition is bounded too (#3145): a read
 * that does not finish in time terminates the worker and rejects with an `OcrTimeoutError`, and a
 * worker thread that dies mid-read rejects at once with an `OcrWorkerCrashError` (#3258).
 */
export class TesseractOcrRunner implements OcrRunner {
  private readonly startupTimeoutMs: number;
  private readonly recognizeTimeoutMs: number;
  private readonly dataOptions: TesseractDataOptions | undefined;
  private readonly loadStarter: (dataOptions: TesseractDataOptions) => Promise<OcrWorkerStarter>;

  constructor(opts: TesseractOcrRunnerOptions = {}) {
    this.startupTimeoutMs = opts.startupTimeoutMs ?? OCR_STARTUP_TIMEOUT_MS;
    this.recognizeTimeoutMs = opts.recognizeTimeoutMs ?? OCR_RECOGNIZE_TIMEOUT_MS;
    this.dataOptions = opts.dataOptions;
    this.loadStarter = opts.loadStarter ?? loadTesseractStarter;
  }

  async recognize(imageBuffer: Buffer): Promise<OcrWord[]> {
    const worker = await startOcrWorkerWithin(
      () => this.loadStarter(this.dataOptions ?? tesseractDataOptions()),
      this.startupTimeoutMs,
    );
    let alreadyStopped = false;
    try {
      const { data } = await recognizeWithin(worker, imageBuffer, this.recognizeTimeoutMs, worker.crash);
      const lines = new Map<string, number>(); // one id per OCR line, by the line's own box
      return ((data.words ?? []) as TesseractWord[]).map((w) => ({
        text: w.text.trim(),
        bbox: {
          x: w.bbox.x0,
          y: w.bbox.y0,
          w: w.bbox.x1 - w.bbox.x0,
          h: w.bbox.y1 - w.bbox.y0,
        },
        confidence: w.confidence,
        ...(w.line ? { line: lineId(lines, w.line.bbox) } : {}),
      }));
    } catch (e: unknown) {
      // recognizeWithin already terminated the worker; awaiting it again could wait on a dead thread
      alreadyStopped = e instanceof OcrTimeoutError || e instanceof OcrWorkerCrashError;
      throw e;
    } finally {
      if (!alreadyStopped) await worker.terminate();
    }
  }
}

interface TesseractWord {
  text: string;
  confidence: number;
  bbox: TesseractBox;
  line?: { bbox: TesseractBox };
}

interface TesseractBox {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

function lineId(lines: Map<string, number>, box: TesseractBox): number {
  const key = `${box.x0},${box.y0},${box.x1},${box.y1}`;
  const id = lines.get(key) ?? lines.size;
  lines.set(key, id);
  return id;
}
