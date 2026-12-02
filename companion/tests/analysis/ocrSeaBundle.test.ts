import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

// #3197: the portable (SEA) build bundles the server with esbuild as CommonJS, where
// `import.meta.url` is an empty stub. tesseractDataOptions() used it in a default parameter,
// so every OCR call in the portable build threw ERR_INVALID_URL — even with DFIR_OCR_CACHE set.
// This bundles the real function with the build-sea options and runs it in a child process.

const COMPANION_DIR = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const OCR_MODULE = join(COMPANION_DIR, "src", "analysis", "ocrRedact.ts");

let work: string;
let bundle: string;

function runBundle(env: Record<string, string | undefined>): string {
  return execFileSync(process.execPath, [bundle], {
    // sharp is external (as in build-sea); NODE_PATH lets the bundle's require find it here.
    env: { ...env, NODE_PATH: join(COMPANION_DIR, "node_modules") },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"], // a child's stderr stays out of the run's (childStderr.test.ts)
    timeout: 30_000,
  }).trim();
}

describe("OCR data options in the esbuild CJS (SEA) bundle (#3197)", () => {
  beforeAll(async () => {
    work = mkdtempSync(join(tmpdir(), "ocr-sea-bundle-"));
    const entry = join(work, "entry.ts");
    writeFileSync(
      entry,
      `import { tesseractDataOptions } from ${JSON.stringify(OCR_MODULE)};\n` +
        `process.stdout.write(JSON.stringify(tesseractDataOptions()));\n`,
    );
    bundle = join(work, "bundle.cjs");
    await build({
      entryPoints: [entry],
      outfile: bundle,
      platform: "node",
      target: "node20",
      format: "cjs",
      bundle: true,
      external: ["sharp"],
      logLevel: "silent",
      logOverride: { "empty-import-meta": "silent" },
    });
  }, 60_000);

  afterAll(() => {
    if (work) rmSync(work, { recursive: true, force: true });
  });

  it("honours DFIR_OCR_CACHE without touching import.meta.url", () => {
    const cache = join(work, "ocr-cache");
    const out = runBundle({ ...process.env, DFIR_OCR_CACHE: cache });
    expect(JSON.parse(out)).toEqual({ cachePath: cache });
  });

  it("falls back to a model next to the executable or the temp cache instead of throwing", () => {
    const tmp = join(work, "tmp");
    const env = { ...process.env, DFIR_OCR_CACHE: undefined, TMPDIR: tmp, TMP: tmp, TEMP: tmp };
    const parsed = JSON.parse(runBundle(env)) as { cachePath?: string; langPath?: string };
    if (parsed.langPath !== undefined) {
      expect(parsed).toMatchObject({ gzip: false, cacheMethod: "none" });
    } else {
      expect(parsed.cachePath).toBe(join(tmp, "dfir-companion-ocr"));
    }
  });
});
