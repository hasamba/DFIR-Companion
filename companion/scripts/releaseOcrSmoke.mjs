#!/usr/bin/env node
// Release smoke test for screenshot OCR inside a BUILT portable artifact (#3257).
//
// #3197 broke OCR in the portable EXE/AppImage (the tesseract worker tree was not where the SEA
// bundle looked for it) with every check green, because nothing ever launched the packaged binary.
// The release jobs run this against the finished artifact: launch it, create a throwaway case,
// post a capture of a synthetic PNG holding a known word, and poll the OCR search route until the
// word comes back. Plain .mjs, no dependencies, so it runs under bare `node` on both runners.
//
//   node scripts/releaseOcrSmoke.mjs --prefetch-model .ocr-model
//   node scripts/releaseOcrSmoke.mjs --model .ocr-model -- <artifact> [artifact args...]
//
// The model is downloaded once (pinned SHA-256, two CDNs, retries) and seeded where the product's
// DEFAULT cache resolution looks (<os temp>/dfir-companion-ocr), so the smoke exercises the same
// lookup an analyst's portable build does. DFIR_OCR_CACHE is deliberately left unset.

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

/** tesseract.js 5.x fetches this for OEM 1 (LSTM only); identical bytes on both CDNs. */
export const MODEL_SHA256 = "45b4cb346724ac1774f1c36f42f182b887bcdb28ebe63e6fff90ac41f3fcff91";
export const MODEL_FILE = "eng.traineddata";
const MODEL_PATH = "@tesseract.js-data/eng@1.0.0/4.0.0_best_int/eng.traineddata.gz";
const MODEL_URLS = [`https://cdn.jsdelivr.net/npm/${MODEL_PATH}`, `https://unpkg.com/${MODEL_PATH}`];
/** The folder ocrRedact.ts's tesseractDataOptions() falls back to under the OS temp dir. */
const OCR_TEMP_SUBDIR = "dfir-companion-ocr";
export const SMOKE_WORD = "smoketest";
const FIXTURE = fileURLToPath(new URL("../tests/fixtures/ocr-smoke/ocr-smoke.png", import.meta.url));

const DOWNLOAD_TRIES_PER_MIRROR = 3;
const DOWNLOAD_TIMEOUT_MS = 60_000;
const HEALTH_TIMEOUT_MS = 120_000;
const SEARCH_TIMEOUT_MS = 180_000;
const REQUEST_TIMEOUT_MS = 15_000;
const POLL_MS = 2_000;
const STOP_GRACE_MS = 5_000;
const ATTEMPTS = 2;
const LOG_TAIL_LINES = 120;
const REQUEST_LOG = /\s\[req\]\s/;
/** ocrIndexer.ts gives up on a capture after logging this; waiting longer cannot help. */
const OCR_FAILED_LOG = /OCR index failed/;

/** A smoke failure. `retryable: false` means OCR produced a definite wrong answer. */
class SmokeError extends Error {
  constructor(message, retryable = true) {
    super(message);
    this.retryable = retryable;
  }
}

/** Parses `[--model dir] [--prefetch-model dir] [-- command args...]`. Throws on bad input. */
export function parseSmokeArgs(argv) {
  const opts = { model: undefined, prefetchModel: undefined, command: undefined, commandArgs: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") {
      [opts.command, ...opts.commandArgs] = argv.slice(i + 1);
      break;
    }
    if (arg !== "--model" && arg !== "--prefetch-model") throw new Error(`unknown argument: ${arg}`);
    const value = argv[++i];
    if (!value || value.startsWith("--")) throw new Error(`${arg} needs a directory`);
    opts[arg === "--model" ? "model" : "prefetchModel"] = value;
  }
  if (!opts.command && !opts.prefetchModel) throw new Error("no command to launch (pass it after --)");
  if (opts.command && !opts.model) throw new Error("a smoke run needs --model <dir>");
  return opts;
}

export function modelMatches(bytes) {
  return createHash("sha256").update(bytes).digest("hex") === MODEL_SHA256;
}

/** found | pending | wrong (indexed without the word: OCR ran and misread) | disabled. */
export function judgeSearch(body, screenshotFile) {
  if (body?.enabled === false) return "disabled";
  const hits = Array.isArray(body?.hits) ? body.hits : [];
  if (hits.some((h) => h?.screenshotFile === screenshotFile)) return "found";
  return Number(body?.indexed) >= 1 ? "wrong" : "pending";
}

/** The child's env: inherited DFIR_* and Node module overrides dropped, a throwaway server set. */
export function smokeEnv(base, { port, workDir, tempDir }) {
  const dropped = (key) => {
    const k = key.toUpperCase();
    return k.startsWith("DFIR_") || k === "NODE_PATH" || k === "NODE_OPTIONS";
  };
  const kept = Object.fromEntries(Object.entries(base).filter(([k]) => !dropped(k)));
  return {
    ...kept,
    DFIR_HOST: "127.0.0.1",
    DFIR_PORT: String(port),
    DFIR_CASES_ROOT: join(workDir, "cases"),
    DFIR_ENV_FILE: join(workDir, "absent.env"),
    DFIR_LOG_DIR: join(workDir, "logs"),
    DFIR_LOG_LEVEL: "debug",
    DFIR_OCR_SEARCH: "on",
    TMPDIR: tempDir,
    TEMP: tempDir,
    TMP: tempDir,
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (msg) => console.log(`[ocr-smoke] ${msg}`);

async function downloadOnce(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const bytes = Buffer.from(await res.arrayBuffer());
  if (!modelMatches(bytes)) throw new Error(`checksum mismatch (${bytes.length} bytes)`);
  return bytes;
}

/** Ensures `<dir>/eng.traineddata` holds the pinned model; a cache hit is re-verified too. */
export async function prefetchModel(dir) {
  mkdirSync(dir, { recursive: true });
  const target = join(dir, MODEL_FILE);
  if (existsSync(target)) {
    if (modelMatches(readFileSync(target))) return log(`cached model verified: ${target}`);
    log(`cached model failed its checksum, downloading again`);
    rmSync(target, { force: true });
  }
  const errors = [];
  for (const url of MODEL_URLS) {
    for (let attempt = 1; attempt <= DOWNLOAD_TRIES_PER_MIRROR; attempt++) {
      try {
        const bytes = await downloadOnce(url);
        writeFileSync(`${target}.part`, bytes);
        renameSync(`${target}.part`, target);
        return log(`model downloaded from ${url}`);
      } catch (err) {
        errors.push(`${url} (try ${attempt}): ${err.message}`);
        await sleep(2_000 * attempt);
      }
    }
  }
  throw new Error(`could not fetch the OCR model:\n  ${errors.join("\n  ")}`);
}

function freePort() {
  return new Promise((ok, fail) => {
    const srv = createServer();
    srv.once("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => ok(port));
    });
  });
}

/** A launched artifact: its exit state and the tail of what it printed. */
function launch(command, args, env, cwd) {
  const isPath = command.includes("/") || command.includes(sep);
  const child = spawn(isPath ? resolve(command) : command, args, {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    detached: process.platform !== "win32", // own process group, so the AppImage tree dies with it
  });
  const state = { child, exited: null, ocrFailure: null, lines: [] };
  const keep = (chunk) => {
    // The per-request access log is the smoke's own polling; it would push the OCR error out.
    const lines = String(chunk)
      .split(/\r?\n/)
      .filter((l) => l && !REQUEST_LOG.test(l));
    state.lines.push(...lines);
    state.ocrFailure ??= lines.find((l) => OCR_FAILED_LOG.test(l)) ?? null;
    if (state.lines.length > LOG_TAIL_LINES) state.lines.splice(0, state.lines.length - LOG_TAIL_LINES);
  };
  child.stdout.on("data", keep);
  child.stderr.on("data", keep);
  child.on("error", (err) => (state.exited = `failed to start: ${err.message}`));
  child.on("exit", (code, signal) => (state.exited = `exited with code ${code ?? signal}`));
  return state;
}

/** True while any process in the child's group is alive (POSIX; the group id is the child's pid). */
function groupAlive(pid) {
  try {
    process.kill(-pid, 0);
    return true;
  } catch {
    return false;
  }
}

function signalGroup(pid, signal) {
  try {
    process.kill(-pid, signal);
  } catch {
    /* already gone */
  }
}

/**
 * Stops the artifact and everything it spawned. The AppImage runtime forks the server and may exit
 * first, so the process GROUP is checked and killed, not just the direct child.
 */
async function stop(state) {
  const { child } = state;
  if (child.pid === undefined) return;
  if (process.platform === "win32") {
    if (!state.exited) spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
  } else {
    signalGroup(child.pid, "SIGTERM");
    const deadline = Date.now() + STOP_GRACE_MS;
    while (groupAlive(child.pid) && Date.now() < deadline) await sleep(200);
    if (groupAlive(child.pid)) signalGroup(child.pid, "SIGKILL");
  }
  // A surviving grandchild must not hold the pipes, and with them this script, open.
  child.stdout.destroy();
  child.stderr.destroy();
}

async function request(base, path, init = {}) {
  const res = await fetch(`${base}${path}`, {
    ...init,
    headers: { "content-type": "application/json", ...(init.headers ?? {}) },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const text = await res.text();
  let body;
  try {
    body = text ? JSON.parse(text) : {};
  } catch {
    body = { raw: text.slice(0, 300) };
  }
  return { status: res.status, body };
}

/** Polls `probe` until it returns a value, the deadline passes, or the server dies. */
async function pollUntil(state, timeoutMs, what, probe) {
  const deadline = Date.now() + timeoutMs;
  let last = "no answer yet";
  while (Date.now() < deadline) {
    if (state.exited) throw new SmokeError(`server ${state.exited} while waiting for ${what}`);
    try {
      const value = await probe();
      if (value !== undefined) return value;
    } catch (err) {
      if (err instanceof SmokeError) throw err;
      last = err.message;
    }
    await sleep(POLL_MS);
  }
  throw new SmokeError(`timed out after ${timeoutMs / 1000}s waiting for ${what} (last: ${last})`);
}

async function expectCreated(base, path, payload, what) {
  const { status, body } = await request(base, path, { method: "POST", body: JSON.stringify(payload) });
  if (status !== 201) throw new SmokeError(`${what} returned HTTP ${status}: ${JSON.stringify(body)}`);
  return body;
}

async function exerciseOcr(state, base) {
  await pollUntil(state, HEALTH_TIMEOUT_MS, "/health", async () =>
    (await request(base, "/health")).status === 200 ? true : undefined,
  );
  log("server is up");
  const caseId = `ocr-smoke-${Date.now()}`;
  await expectCreated(base, "/cases", { caseId, name: "Release OCR smoke" }, "POST /cases");
  const capture = await expectCreated(
    base,
    "/captures",
    {
      caseId,
      timestamp: new Date().toISOString(),
      url: "https://example.invalid/release-ocr-smoke",
      tabTitle: "Release OCR smoke",
      triggerType: "manual",
      imageBase64: readFileSync(FIXTURE).toString("base64"),
    },
    "POST /captures",
  );
  if (!capture.screenshotFile) throw new SmokeError("the capture response named no screenshot file");
  log(`capture stored as ${capture.screenshotFile}; waiting for OCR`);
  const searchPath = `/cases/${caseId}/ocr-search?q=${SMOKE_WORD}`;
  await pollUntil(state, SEARCH_TIMEOUT_MS, `OCR to find "${SMOKE_WORD}"`, async () => {
    const { status, body } = await request(base, searchPath);
    if (status !== 200) throw new Error(`ocr-search HTTP ${status}`);
    const verdict = judgeSearch(body, capture.screenshotFile);
    if (verdict !== "found" && state.ocrFailure)
      throw new SmokeError(`the server logged: ${state.ocrFailure}`);
    if (verdict === "found") return true;
    if (verdict === "pending") return undefined;
    throw new SmokeError(`OCR search answered "${verdict}": ${JSON.stringify(body)}`, false);
  });
}

function seedModel(modelDir, tempDir) {
  const bytes = readFileSync(join(modelDir, MODEL_FILE));
  if (!modelMatches(bytes)) throw new SmokeError(`${modelDir}/${MODEL_FILE} failed its checksum`, false);
  mkdirSync(join(tempDir, OCR_TEMP_SUBDIR), { recursive: true });
  const seeded = join(tempDir, OCR_TEMP_SUBDIR, MODEL_FILE);
  writeFileSync(seeded, bytes);
  return { path: seeded, mtimeMs: statSync(seeded).mtimeMs };
}

/** Every eng.traineddata under `dir` (bounded depth; the AppImage extract lives under it too). */
function findModelCopies(dir, depth = 6) {
  if (depth < 0 || !existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = join(dir, e.name);
    if (e.isDirectory() && !e.isSymbolicLink()) return findModelCopies(full, depth - 1);
    return e.name === MODEL_FILE ? [full] : [];
  });
}

/**
 * The artifact must have READ the seeded model. A broken cache lookup makes tesseract download the
 * model from its CDN and write it wherever it resolved, so a second copy (or a rewritten seed) is
 * a failure even though the word was found.
 */
function assertSeedWasUsed(seed, workDir, command) {
  const roots = [workDir];
  if (command.includes("/") || command.includes(sep)) roots.push(dirname(resolve(command)));
  const copies = [...new Set(roots.flatMap((r) => findModelCopies(r)))].filter((p) => p !== seed.path);
  if (copies.length > 0)
    throw new SmokeError(`OCR ignored the seeded model and fetched its own: ${copies.join(", ")}`, false);
  if (statSync(seed.path).mtimeMs !== seed.mtimeMs)
    throw new SmokeError("OCR rewrote the seeded model, so it did not load it from the cache", false);
}

async function runAttempt(opts, attempt) {
  const workDir = mkdtempSync(join(tmpdir(), "dfir-ocr-smoke-"));
  const tempDir = join(workDir, "tmp");
  mkdirSync(tempDir, { recursive: true });
  const seed = seedModel(opts.model, tempDir);
  const port = await freePort();
  log(`attempt ${attempt}: launching ${opts.command} on port ${port}`);
  const state = launch(
    opts.command,
    opts.commandArgs,
    smokeEnv(process.env, { port, workDir, tempDir }),
    workDir,
  );
  try {
    await exerciseOcr(state, `http://127.0.0.1:${port}`);
    assertSeedWasUsed(seed, workDir, opts.command);
    log(`PASS: OCR found "${SMOKE_WORD}" in the built artifact`);
  } catch (err) {
    console.error(`[ocr-smoke] attempt ${attempt} FAILED: ${err.message}`);
    console.error(`[ocr-smoke] last ${state.lines.length} server log lines:\n${state.lines.join("\n")}`);
    throw err;
  } finally {
    await stop(state);
    rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  }
}

export async function runSmoke(opts) {
  for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
    try {
      return await runAttempt(opts, attempt);
    } catch (err) {
      const retryable = !(err instanceof SmokeError) || err.retryable;
      if (!retryable || attempt === ATTEMPTS) throw err;
      log("retrying once with a fresh port and temp dir");
    }
  }
}

async function main() {
  const opts = parseSmokeArgs(process.argv.slice(2));
  if (opts.prefetchModel) await prefetchModel(opts.prefetchModel);
  if (opts.command) await runSmoke(opts);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error(`::error::release OCR smoke failed: ${err.message}`);
    process.exit(1);
  });
}
