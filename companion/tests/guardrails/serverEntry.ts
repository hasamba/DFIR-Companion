// The real server in its own process, on a throwaway root, with nothing it could reach.
//
// startServer, not createApp: createApp(store) alone builds a skeleton whose routes answer "not
// configured" before they read a field, so a sweep over it proves nothing. A child process, because
// startServer returns no handle to close.
import { dirname, join } from "node:path";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { getAiLimiter } from "../../src/http/rateLimiter.js";
import { startServer } from "../../src/server.js";
import { installOpenFilesProbe } from "./openFilesProbe.js";
import { installStateLockHold } from "./stateLockHold.js";

// The pipe closes when the test process ends, however it ends, so no server outlives its test.
process.stdin.on("close", () => process.exit(0)).resume();

/** What one test file may change: settings (team mode), and one local origin the server may fetch. */
export interface EntryOptions {
  env?: Record<string, string>;
  allowOrigin?: string;
  /** Lift the per-case cap on AI requests: a test that presses every button would be refused by speed. */
  noAiLimit?: boolean;
  /** Let the test park the case state lock (stateLockHold.ts). */
  holdLock?: boolean;
  /** Write to this file what the server holds open under a folder at each move or removal of it. */
  openFilesLog?: string;
  /** Wait 1 ms, not 500 ms and doubling, before an AI call is tried again. As many tries are made. */
  shortRetries?: boolean;
}

const [casesRoot, port, options = "{}"] = process.argv.slice(2);
const {
  env = {},
  allowOrigin,
  noAiLimit,
  holdLock,
  shortRetries,
  openFilesLog,
} = JSON.parse(options) as EntryOptions;
for (const key of Object.keys(process.env)) if (key.startsWith("DFIR_")) delete process.env[key];
// Never the developer's .env: it holds real provider keys.
process.env.DFIR_ENV_FILE = join(dirname(casesRoot), "none.env");
process.env.DFIR_OCR_SEARCH = "off";
process.env.DFIR_DROP_ENABLED = "on";
process.env.DFIR_DROP_POLL_S = "2";
// Every provider family points at a closed local port, so no body a route accepts can leave the machine.
for (const family of ["DFIR_AI", "DFIR_AI_SYNTH", "DFIR_VISION"]) {
  process.env[`${family}_PROVIDER`] = "openai";
  process.env[`${family}_BASE_URL`] = "http://127.0.0.1:9/v1";
  process.env[`${family}_KEY`] = "stub";
  process.env[`${family}_MODEL`] = "stub";
}
if (allowOrigin) {
  for (const family of ["DFIR_AI", "DFIR_AI_SYNTH", "DFIR_VISION"])
    process.env[`${family}_BASE_URL`] = `${allowOrigin}/v1`;
}
Object.assign(process.env, env);
const network = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const url = input instanceof Request ? input.url : String(input);
  if (allowOrigin && url.startsWith(`${allowOrigin}/`)) return network(input, init);
  return Promise.reject(new Error("network is off in the guardrail server"));
};
if (holdLock) installStateLockHold();
if (openFilesLog) installOpenFilesProbe(openFilesLog, casesRoot);
if (noAiLimit) getAiLimiter().tryAcquire = () => true;
if (shortRetries) {
  // The one method every AI call of the pipeline is retried through.
  type Retrying = (id: string, label: string, fn: () => unknown, retries: number, waitMs: number) => unknown;
  const pipeline = AnalysisPipeline.prototype as unknown as { withRetry: Retrying };
  const real = pipeline.withRetry;
  pipeline.withRetry = function (this: unknown, id, label, fn, retries) {
    return real.call(this, id, label, fn, retries, 1);
  };
}
startServer(casesRoot, Number(port), "127.0.0.1", join(dirname(casesRoot), "logs"));
