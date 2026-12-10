import { spawn } from "node:child_process";
import { ARTIFACT_RE, artifactRefs, isArtifactRef, readHuntArtifactRows } from "./artifactRefs.js";
import type { HuntResultsByArtifact } from "./artifactRefs.js";
import {
  ARTIFACT_CATALOG_VQL,
  catalogSources,
  normalizeCatalogRow,
  parseArtifactParams,
  type VeloArtifactInfo,
} from "./artifactCatalog.js";
import * as up from "./uploadVql.js"; // upload readers + the AI Agent Forensics manifest-only guard (#2690)
// Re-exported so the artifact-definition metadata keeps its long-standing import path.
export {
  parseArtifactParams,
  parseArtifactSources,
  type VeloArtifactInfo,
  type VeloArtifactParam,
} from "./artifactCatalog.js";
import {
  CLIENT_RE,
  FLOW_RE,
  HUNT_RE,
  matchClient,
  normalizeClientRow,
  type VeloClientRecord,
} from "./clientInventory.js";
import { normalizeCpuLimitPercent } from "../../analysis/huntCpuLimit.js";
import { tempArtifactName } from "../../analysis/veloTempArtifactName.js"; // #3323: digest-named, never shared across queries
import * as snap from "./clientSnapshot.js"; // the one fleet-read row limit + its "list was cut" flag (#2887)
// Re-exported so the inventory record/normalizer/matcher keep their long-standing import path.
export { matchClient, normalizeClientRow, type VeloClientRecord } from "./clientInventory.js";
import { ChildOutputCollector } from "../childOutput.js";
import { containedWhereOrThrow, MAX_READ_WHERE_LENGTH } from "../../analysis/vqlInput.js";
import { sanitizeVqlDurations, splitVqlStatements } from "../../analysis/vqlStatements.js";
import { buildHuntArtifact, oneLine } from "./huntArtifactYaml.js";
import * as tgt from "./huntTarget.js"; // labels win over the OS (#3387)
// Re-exported: moved to analysis/ so Watson's launch check runs on exactly the text launched.
export { sanitizeVqlDurations, splitVqlStatements } from "../../analysis/vqlStatements.js";
import { buildHuntSpec, HuntSpecError, type HuntSpecCheck } from "./huntSpec.js";
import { parseHuntClientCounts, type HuntClientCounts } from "./huntClientCounts.js";
export type { HuntClientCounts } from "./huntClientCounts.js";
import { parseReachedClients, reachedClientsVql, type HuntReachedClient } from "./huntReachedClients.js";
export type { HuntReachedClient } from "./huntReachedClients.js";
import * as fpv from "./veloArtifactFingerprint.js"; // #2700 re-import change detection
export { HuntSpecError } from "./huntSpec.js"; // the route answers it 400: the bundle, not the server
import {
  collectLaunchError,
  noLaunchIdMessage,
  translateVelociraptorError,
  vqlLogErrors,
} from "./vqlDiagnostics.js";
import { cappedReadProgram, sortNewest, sortedReadTimeout } from "./veloNewestRead.js";
import type { NewestOrder, NewestRun } from "./veloNewestRead.js";
import { parseArtifactTools, parseToolInventory, type VeloArtifactTool } from "./artifactTools.js";
import { viaQueryFiles } from "./vqlQueryFiles.js"; // a quiet (secret-bearing) program never in argv (#3336)
import type { TempArtifactRegistry } from "./tempArtifactRegistry.js"; // #3334: launches + restore-before-read
import { readWithTempArtifacts } from "./tempArtifactEnsure.js";
import { launchTracked } from "./tempArtifactLaunch.js";
import { veloServerIdentityStrict } from "./collectorServerIdentity.js";

// Run the hunt-pivot queries the Companion generates against a Velociraptor server through its API.
// The hunt-pivot is run as a HUNT across ALL enrolled endpoints (not server-side): the pivot VQL is
// packaged as a CLIENT artifact (`artifact_set`), a hunt is launched (`hunt`), and results are read
// back per client (`hunt_results`) — so "find this file" searches every connected endpoint.
//
// Velociraptor's API is gRPC + mTLS driven by an `api_client` config (`velociraptor config
// api_client …`); rather than reimplement gRPC/mTLS in Node we shell out to the `velociraptor`
// binary with `--api_config`. The query runner is INJECTABLE so tests never spawn a process or touch
// the network (mirrors the EnrichmentProvider/AIProvider fetchFn pattern).
//
// Powerful capability (creates artifacts + hunts on your estate), so it is OFF by default and only
// enabled when DFIR_VELOCIRAPTOR_API_CONFIG is set. Localhost + analyst-driven.

export interface VelociraptorApiConfig {
  apiConfigPath: string; // path to the api_client config yaml (velociraptor config api_client …)
  binary: string; // velociraptor executable (PATH name or absolute path)
  timeoutMs: number; // per-query timeout
  maxRows: number; // cap rows returned to the caller
  maxOutputBytes: number; // hard cap on captured stdout for interactive queries (kill the child if exceeded)
  collectMaxOutputBytes?: number; // larger cap for bundle-hunt collection (rows + uploaded JSON); forensic data is big
  collectMaxRows?: number; // larger ROW cap for the same collection reads; falls back to maxRows when unset
  guiUrl?: string; // optional Velociraptor GUI base URL, for deep-linking to a launched hunt
  guiOrg?: string; // Velociraptor org for the deep link (?org_id=…); default "root" (the GUI requires it)
  uploadVql?: string; // optional override for the hunt-uploads VQL (DFIR_VELOCIRAPTOR_UPLOAD_VQL); __HUNT_ID__ placeholder
  flowUploadVql?: string; // optional override for the flow-uploads VQL (DFIR_VELOCIRAPTOR_FLOW_UPLOAD_VQL); __CLIENT_ID__/__FLOW_ID__ placeholders
  monitorVql?: string; // optional override for the per-client client-event read VQL (DFIR_VELOCIRAPTOR_MONITOR_VQL); see DEFAULT_MONITOR_VQL
  monitorAllVql?: string; // optional override for the ALL-clients client-event read VQL (DFIR_VELOCIRAPTOR_MONITOR_ALL_VQL); see DEFAULT_MONITOR_ALL_VQL
  monitoredVql?: string; // optional override for the "configured client-event artifacts" VQL (DFIR_VELOCIRAPTOR_MONITORED_VQL); see DEFAULT_MONITORED_VQL
}

export interface VqlRunResult {
  rows: unknown[];
  raw: string;
  stderr?: string; // the child's bounded stderr — where a VQL-level failure is reported (vqlDiagnostics.ts)
}

// A runner executes one or more VQL statements (each becomes a positional `query` arg) and returns
// the combined rows. Real impl spawns the binary; tests inject a mock.
export type VqlRunner = (
  statements: string[],
  opts: { timeoutMs: number; maxOutputBytes: number; quiet?: boolean }, // quiet: no -v (#3336)
) => Promise<VqlRunResult>;

// Parse `velociraptor query --format json` output. Primary form is a single JSON array of row
// objects; we also accept JSONL (one row per line) and tolerate trailing noise. Non-JSON → [].
export function parseVqlOutput(stdout: string): unknown[] {
  const text = String(stdout || "").trim();
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed;
    if (parsed && typeof parsed === "object") return [parsed];
  } catch {
    // fall through to JSONL
  }
  const rows: unknown[] = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    try {
      const v = JSON.parse(t);
      if (Array.isArray(v)) rows.push(...v);
      else rows.push(v);
    } catch {
      // skip non-JSON lines (e.g. a stray log line)
    }
  }
  return rows;
}

// Hunt expiry (relative, not an absolute date). Velociraptor's own hunt() default keeps a hunt
// scheduling NEW clients for a WEEK; a Companion triage hunt rarely needs that long, so we default to
// ONE HOUR. The UI offers three relative presets and the value is carried as seconds.
export const HUNT_EXPIRY_HOUR = 3600;
export const HUNT_EXPIRY_DAY = 86_400;
export const HUNT_EXPIRY_WEEK = 604_800;
export const DEFAULT_HUNT_EXPIRY_SECONDS = HUNT_EXPIRY_HOUR;
const MAX_HUNT_EXPIRY_SECONDS = 2_592_000; // 30 days — a sane ceiling
const MIN_HUNT_EXPIRY_SECONDS = 60;

// Resolve a requested hunt expiry (seconds) to a positive integer, falling back to the one-hour default
// and clamping to [60s, 30d]. Non-finite / non-positive input → the fallback.
export function normalizeHuntExpirySeconds(
  v: unknown,
  fallback: number = DEFAULT_HUNT_EXPIRY_SECONDS,
): number {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(MAX_HUNT_EXPIRY_SECONDS, Math.max(MIN_HUNT_EXPIRY_SECONDS, Math.floor(n)));
}

// Transient process-spawn failures: the velociraptor binary is briefly locked when we try to launch it
// — antivirus real-time scan, a syncing client (Dropbox/OneDrive), or a concurrent spawn of the same
// exe — so spawn() throws EPERM/EBUSY/EACCES/ETXTBSY even though the binary is fine. (Same class
// atomicWrite retries for file renames; here the symptom is "error: spawn EPERM" deploying a 2nd hunt.)
const TRANSIENT_SPAWN = new Set(["EPERM", "EBUSY", "EACCES", "ETXTBSY"]);

// An Error tagged with the OS code of a spawn-LAUNCH failure (binary couldn't start). Only these are
// retried; a query/exit failure (the binary ran, then errored) carries no spawnCode and is never retried.
interface SpawnLaunchError extends Error {
  spawnCode?: string;
}

// Build the message for a spawn-launch failure. EPERM/EACCES on a binary that otherwise runs fine is
// almost always the OS security stack denying CreateProcess — and when it's PERSISTENT for only SPECIFIC
// hunts (works for others, survives the retries below), it's antivirus/EDR blocking the velociraptor
// process because that hunt's VQL command line carries credential-dump indicators (e.g. `lsass.dmp`),
// which trips command-line heuristics. Retrying can't clear a policy block, so point the analyst at the
// real remedy. Pure + exported for unit testing. (A genuinely transient lock — sync client / AV file
// scan — is retried automatically by retryTransientSpawn before this surfaces.)
export function spawnErrorMessage(binary: string, err: { message?: string; code?: string }): string {
  const base = `Failed to run velociraptor binary "${binary}": ${err?.message ?? "spawn failed"}`;
  if (err?.code === "EPERM" || err?.code === "EACCES") {
    return (
      base +
      " — the OS denied launching it. If this happens only for SPECIFIC hunts (others deploy fine), your" +
      " antivirus/EDR is most likely blocking the velociraptor process because that hunt's VQL command line" +
      " contains credential-dump indicators (e.g. lsass.dmp). Fix: add an exclusion for the velociraptor" +
      " binary in your AV/EDR, or copy the VQL and run that hunt from the Velociraptor GUI."
    );
  }
  return base;
}

// Retry an attempt while it fails with a TRANSIENT spawn-launch error; rethrow anything else (a real
// ENOENT/bad-config or a query failure) immediately. Exported + injectable sleep so the backoff logic
// is unit-tested without spawning a process. Mirrors atomicWrite's linear backoff (capped 500ms).
export async function retryTransientSpawn<T>(
  attempt: () => Promise<T>,
  opts: { retries?: number; sleep?: (ms: number) => Promise<void> } = {},
): Promise<T> {
  const retries = opts.retries ?? 6;
  const sleep = opts.sleep ?? ((ms) => new Promise<void>((r) => setTimeout(r, ms)));
  for (let i = 0; ; i++) {
    try {
      return await attempt();
    } catch (e) {
      const code = (e as SpawnLaunchError).spawnCode;
      if (i >= retries || !code || !TRANSIENT_SPAWN.has(code)) throw e;
      await sleep(Math.min(500, 40 * (i + 1)));
    }
  }
}

/** The runner's own per-query timeout, TAGGED so callers can tell it from any text (#3376). */
export class VeloQueryTimeoutError extends Error {
  constructor(readonly timeoutMs: number) {
    super(`Velociraptor query timed out after ${timeoutMs}ms`);
    this.name = "VeloQueryTimeoutError";
  }
}

// One spawn attempt. A LAUNCH failure (spawn threw synchronously — which Windows does for EPERM, so the
// 'error' event never fires — OR the async 'error' event) rejects with `spawnCode` set so the caller can
// retry a transient one. A timeout / output-cap / non-zero exit rejects WITHOUT spawnCode (the binary
// ran; retrying would just repeat the failure).
function spawnVqlOnce(
  config: VelociraptorApiConfig,
  statements: string[],
  opts: { timeoutMs: number; maxOutputBytes: number; quiet?: boolean },
): Promise<VqlRunResult> {
  return new Promise<VqlRunResult>((resolve, reject) => {
    // `-v` is the only way a VQL-level failure becomes visible at all (see vqlDiagnostics.ts);
    // `--nobanner` drops the ASCII art it would otherwise add. Both write to stderr, never stdout,
    // so the jsonl rows stay clean.
    const flags = [...(opts.quiet ? [] : ["-v"]), "--nobanner", "query", "--format", "jsonl"]; // quiet: a secret-bearing launch (#3336)
    const args = ["--api_config", config.apiConfigPath, ...flags, ...statements];
    const launchFailed = (e: unknown): void => {
      const code = (e as NodeJS.ErrnoException).code || "ESPAWN";
      const err = new Error(
        spawnErrorMessage(config.binary, { message: (e as Error).message, code }),
      ) as SpawnLaunchError;
      err.spawnCode = code;
      reject(err);
    };
    let child;
    try {
      child = spawn(config.binary, args, { windowsHide: true });
    } catch (e) {
      launchFailed(e); // Windows throws EPERM synchronously — not via the 'error' event
      return;
    }
    const output = new ChildOutputCollector(opts.maxOutputBytes); // real bytes, bounded stderr — see integrations/childOutput.ts
    let killed = false;
    const timer = setTimeout(() => {
      killed = true;
      child.kill();
      reject(new VeloQueryTimeoutError(opts.timeoutMs));
    }, opts.timeoutMs);
    child.stdout.on("data", (d: Buffer) => {
      if (output.pushStdout(d)) {
        killed = true;
        child.kill();
        clearTimeout(timer);
        reject(
          new Error(
            `Velociraptor query output exceeded ${opts.maxOutputBytes} bytes — raise DFIR_VELOCIRAPTOR_COLLECT_MAX_OUTPUT (collection) / DFIR_VELOCIRAPTOR_MAX_OUTPUT, or narrow the query`,
          ),
        );
      }
    });
    child.stderr.on("data", (d: Buffer) => output.pushStderr(d)); // bounded tail, never fatal
    child.on("error", (e) => {
      if (killed) return;
      clearTimeout(timer);
      launchFailed(e); // async spawn failure (e.g. ENOENT) — tagged so a transient one is retried
    });
    child.on("close", (code) => {
      if (killed) return;
      clearTimeout(timer);
      const { stdout: out, stderr: err } = output.text();
      if (code !== 0) {
        // Prefer the DIAGNOSIS over the raw log: with `-v` the real error is preceded by a dozen
        // service-startup INFO lines, and dumping those into the analyst's error banner buries it.
        const signal = vqlLogErrors(err) || err.trim();
        reject(new Error(translateVelociraptorError(signal, err) || `velociraptor exited with code ${code}`));
        return;
      }
      resolve({ rows: parseVqlOutput(out), raw: out, stderr: err });
    });
  });
}

// The real runner: spawn the velociraptor binary with the api config, no shell (each statement is a
// single argv element — no command injection). Uses jsonl output so multiple queries parse robustly.
// Kills the child on timeout or if output blows the cap, and retries a transient spawn-launch lock.
export function spawnVqlRunner(config: VelociraptorApiConfig): VqlRunner {
  const retries = Number(process.env.DFIR_VELOCIRAPTOR_SPAWN_RETRIES);
  return (statements, opts) => {
    if (statements.length === 0)
      return Promise.reject(new Error("No runnable VQL found (the query is empty or only comments)"));
    return retryTransientSpawn(() => viaQueryFiles(statements, opts, (s) => spawnVqlOnce(config, s, opts)), {
      retries: Number.isFinite(retries) && retries >= 0 ? retries : undefined,
    });
  };
}

export interface VelociraptorRunResult {
  rows: unknown[];
  total: number; // total rows the query returned
  truncated: boolean; // true when total > maxRows and rows was capped
}

export interface HuntLaunchResult {
  huntId: string;
  artifact: string; // the Custom.* artifact the hunt collects
  sources: string[]; // its source names (one per pivot statement)
  state: string; // RUNNING / PAUSED / …
  guiUrl?: string; // deep link to the hunt in the Velociraptor GUI (when DFIR_VELOCIRAPTOR_GUI_URL set)
}

// Optional scoping for a bundle hunt — mirrors Velociraptor's hunt include/exclude conditions.
// Default (all empty) = every enrolled client. Labels are AND-of-include / NOT-exclude; os pins
// the client OS. Restricting keeps heavy triage off the whole fleet.
export interface HuntTarget {
  includeLabels?: string[];
  excludeLabels?: string[];
  os?: "windows" | "linux" | "darwin";
}

// Result of launching a hunt over a chosen SET of existing artifacts (the bundle flow). Distinct
// from HuntLaunchResult (the pivot flow, which builds one Custom.* artifact with named sources).
export interface ArtifactHuntLaunchResult {
  targetNotes?: string[]; // where the hunt goes, when that differs from the request (#3387)
  huntId: string;
  artifacts: string[]; // the artifacts the hunt collects (echoed back, validated)
  state: string; // RUNNING / PAUSED / …
  guiUrl?: string;
}

// Result of launching a single-endpoint COLLECTION (issue #70 — collect_client on ONE host).
// Distinct from a hunt (which fans out across the fleet): the VQL runs only on the resolved client.
export interface CollectLaunchResult {
  clientId: string; // the Velociraptor client the collection runs on
  flowId: string; // the launched flow id (F.…)
  hostname: string; // the host the analyst asked for (echoed back)
  artifact: string; // the Custom.* artifact built from the VQL
  sources: string[]; // its source names (one per pivot statement) — to read results back via collectionResults
  guiUrl?: string; // deep link to the flow in the Velociraptor GUI (when DFIR_VELOCIRAPTOR_GUI_URL set)
}

// A file UPLOADED by a hunt's collections (not a result row). Some artifacts (offline collectors,
// THOR/Hayabusa wrappers like Generic.Scanner.ThorZIP) put their real triage data in an uploaded
// JSON file rather than result rows — that JSON is what we ingest.
export interface HuntUpload {
  name: string; // file name (basename of the upload path)
  clientId: string; // the endpoint it came from
  content: string; // the file's text content (read server-side)
}

// An artifact a collect did not import (one that fetched cleanly with zero rows is just absent from
// `results`). No mark: its fetch FAILED (oversized output, timeout, VQL error) — the reason says why.
export interface SkippedArtifact {
  name: string;
  error: string;
  notImported?: "held" | "stopped"; // downloaded, not imported (#2835): held over a size limit / the collect stopped
}

// The upload-reading VQLs (and the AI Agent Forensics manifest-only one) live in uploadVql.ts.

// Default VQL to read a CLIENT_EVENT (monitoring) artifact's rows for one client over a time window
// (#84). Velociraptor's `source()` plugin reads a client's monitoring result set when given an event
// artifact + client_id + start_time/end_time (epoch seconds). __CLIENT_ID__/__ARTIFACT__ are validated
// before substitution; __START__/__END__ are integers; __LIMIT__ bounds the rows. Override per
// Velociraptor version with DFIR_VELOCIRAPTOR_MONITOR_VQL (keep the placeholders + a row-per-event shape).
const DEFAULT_MONITOR_VQL =
  "SELECT * FROM source(client_id='__CLIENT_ID__', artifact='__ARTIFACT__', start_time=__START__, end_time=__END__) LIMIT __LIMIT__";

// Default VQL to read a CLIENT_EVENT artifact's rows across ALL enrolled clients in one monitor (#84
// follow-up). `source()` reads ONE client's monitoring set, so we iterate the fleet with `clients()`
// and read each client's set, stamping the client id onto every row. No __CLIENT_ID__ to inject — the
// client id comes from the `clients()` rows, so there's nothing analyst-controlled in the literal.
// Override per Velociraptor version with DFIR_VELOCIRAPTOR_MONITOR_ALL_VQL (keep the placeholders).
const DEFAULT_MONITOR_ALL_VQL =
  "SELECT * FROM foreach(row={ SELECT client_id FROM clients() }, " +
  "query={ SELECT *, client_id AS ClientId FROM source(client_id=client_id, artifact='__ARTIFACT__', start_time=__START__, end_time=__END__) }) LIMIT __LIMIT__";

// Default VQL to read Velociraptor's client-event monitoring table (#84 follow-up — "listen to
// whatever is already configured"). The VQL function is `get_client_monitoring()` — NOT
// `GetClientMonitoringState()`, which is the Go method / gRPC name and returns null as a VQL call. We
// return the WHOLE `ClientEventTable` proto as one row and walk it in TypeScript
// (`extractMonitoredArtifacts`) — far more robust than proto-path-walking in VQL, which is brittle
// across versions (the proto nests `artifacts.artifacts` + `artifacts.specs` + per-label
// `label_events`, casing varies). Override with DFIR_VELOCIRAPTOR_MONITORED_VQL to return either the
// raw state (one `State` column) or simple `{ artifact }` rows — both are handled.
const DEFAULT_MONITORED_VQL = "SELECT get_client_monitoring() AS State FROM scope()";

// Pure: pull the configured client-event artifact NAMES out of whatever `listMonitoredArtifacts`' VQL
// returned. Handles (a) the raw `GetClientMonitoringState()` proto (wrapped in `State`/`state`, or bare)
// — walking `artifacts.artifacts` (repeated name) + `artifacts.specs[].artifact` + each
// `label_events[].artifacts.…`, tolerant of PascalCase/camelCase — and (b) a custom override returning
// bare strings or `{ artifact | Name | name }` rows. De-duplicated, validated, order-preserving.
export function extractMonitoredArtifacts(rows: readonly unknown[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (v: unknown): void => {
    const name = String(v ?? "").trim();
    if (name && ARTIFACT_RE.test(name) && !seen.has(name)) {
      seen.add(name);
      out.push(name);
    }
  };
  const ci = (o: Record<string, unknown>, ...keys: string[]): unknown => {
    for (const k of keys) if (o[k] != null) return o[k];
    return undefined;
  };
  const walkTable = (tbl: unknown): void => {
    if (!tbl || typeof tbl !== "object") return;
    const t = tbl as Record<string, unknown>;
    const arts = ci(t, "artifacts", "Artifacts");
    if (arts && typeof arts === "object") {
      const a = arts as Record<string, unknown>;
      const names = ci(a, "artifacts", "Artifacts");
      if (Array.isArray(names)) names.forEach(add);
      const specs = ci(a, "specs", "Specs");
      if (Array.isArray(specs))
        for (const s of specs)
          if (s && typeof s === "object") add(ci(s as Record<string, unknown>, "artifact", "Artifact"));
    }
    const labels = ci(t, "label_events", "labelEvents", "LabelEvents");
    if (Array.isArray(labels)) labels.forEach(walkTable);
  };
  for (const row of rows) {
    if (typeof row === "string") {
      add(row);
      continue;
    }
    if (!row || typeof row !== "object") continue;
    const r = row as Record<string, unknown>;
    const simple = ci(r, "artifact", "Name", "name"); // override `{ artifact }` shape
    if (typeof simple === "string") add(simple);
    walkTable(ci(r, "State", "state") ?? r); // raw GetClientMonitoringState() proto
  }
  return out;
}

// How long a fetched artifact CATALOG (listClientArtifacts) stays usable. The catalog only changes when
// someone adds/edits an artifact on the Velociraptor server — rare — while the read costs a full
// subprocess spawn + gRPC round-trip, and interactive UI paths (the bundle time-scope preview fires on
// every dropdown change) hit it repeatedly. 45s is long enough to collapse a burst of UI calls into one
// spawn and short enough that a server-side artifact change shows up on its own within a minute.
export const ARTIFACT_CATALOG_TTL_MS = 45_000;

export const ALL_CLIENTS = "*"; // sentinel client id meaning "every enrolled client"

// An analyst-authored VQL WHERE expression, inlined as `WHERE (${where})`: normalized, and REFUSED
// unless it is one contained boolean expression — see analysis/vqlInput.ts (#843, #853).
function sanitizeWhere(where?: string): string {
  return where ? containedWhereOrThrow(String(where), undefined, MAX_READ_WHERE_LENGTH) : "";
}

export class VelociraptorClient {
  // Short-TTL artifact-catalog cache, keyed by artifact type ("client" / "client_event"). Holds the
  // in-flight PROMISE (not just the settled value) so concurrent callers share one spawn; a REJECTED
  // fetch is evicted immediately so an error is never served from cache. The cache lives on the
  // INSTANCE, so POST /velociraptor/reconnect — which calls buildVelociraptorClient() for a brand-new
  // client — always starts cold; nothing there needs to clear it explicitly.
  private readonly artifactCache = new Map<string, { at: number; rows: Promise<VeloArtifactInfo[]> }>();

  constructor(
    private readonly config: VelociraptorApiConfig,
    private readonly runner: VqlRunner = spawnVqlRunner(config),
    private readonly opts: { tempArtifacts?: TempArtifactRegistry } = {}, // the set's registry (#3334)
  ) {}

  // #3334: a read naming a temporary artifact registers it again first if a cleanup removed it.
  private ensured<T extends { rows: unknown[] }>(refs: string[], read: () => Promise<T>): Promise<T> {
    const deps = { registry: this.opts.tempArtifacts, run: (p: string) => this.runRawLogged(p) };
    const identity = () => veloServerIdentityStrict(this);
    return readWithTempArtifacts(
      { ...deps, identity, onRestored: () => this.invalidateArtifactCache() },
      refs,
      read,
    );
  }

  // `diagnostics` (#2700): the read's VQL log errors — rows plus an error is not a complete read.
  private cap(rows: unknown[], max: number = this.config.maxRows, diagnostics = ""): NewestRun {
    const run = { rows: rows.slice(0, max), total: rows.length, truncated: rows.length > max };
    return diagnostics ? { ...run, diagnostics } : run;
  }

  // Deep link to a hunt in the Velociraptor GUI. The `?org_id=…` MUST come before the `#` fragment
  // (the SPA router reads the org from the query, the hunt from the hash) — without it the GUI opens
  // the wrong/empty org. Defaults to the `root` org; override with DFIR_VELOCIRAPTOR_ORG.
  private huntGuiUrl(huntId: string): string | undefined {
    if (!this.config.guiUrl) return undefined;
    const base = this.config.guiUrl.replace(/\/+$/, "");
    const org = encodeURIComponent(this.config.guiOrg?.trim() || "root");
    return `${base}/app/index.html?org_id=${org}#/hunts/${huntId}`;
  }

  // Deep link to a single client's COLLECTION (flow) in the GUI. Same `?org_id=` before `#` invariant
  // as huntGuiUrl — the SPA reads the org from the query and the flow from the hash route.
  private collectGuiUrl(clientId: string, flowId: string): string | undefined {
    if (!this.config.guiUrl) return undefined;
    const base = this.config.guiUrl.replace(/\/+$/, "");
    const org = encodeURIComponent(this.config.guiOrg?.trim() || "root");
    return `${base}/app/index.html?org_id=${org}#/collected/${clientId}/${flowId}`;
  }

  // Public wrappers over the private GUI-URL builders, so import paths can stamp a per-event
  // deep-link back to the originating hunt/flow. Return undefined when no GUI base URL is configured.
  huntGuiUrlFor(huntId: string): string | undefined {
    return this.huntGuiUrl(huntId);
  }
  flowGuiUrlFor(clientId: string, flowId: string): string | undefined {
    return this.collectGuiUrl(clientId, flowId);
  }

  // Run a single VQL program verbatim (no statement-splitting) — for internal orchestration VQL.
  // maxOutputBytes can be raised for bulk collection reads (forensic data is large).
  private async runRaw(
    program: string,
    maxOutputBytes: number = this.config.maxOutputBytes,
  ): Promise<unknown[]> {
    return (await this.runRawLogged(program, maxOutputBytes)).rows;
  }

  // Same, but keeping the failure REASON from the child's log — for the three launch paths (hunt /
  // bundle hunt / collection), each of which fails by returning a NULL row and exiting 0.
  private async runRawLogged(
    program: string,
    maxOutputBytes: number = this.config.maxOutputBytes,
    timeoutMs: number = this.config.timeoutMs,
    quiet = false,
  ): Promise<{ rows: unknown[]; reason: string; stderr: string; raw: string }> {
    const res = await this.runner([program], { timeoutMs, maxOutputBytes, ...(quiet ? { quiet } : {}) });
    return { rows: res.rows, reason: vqlLogErrors(res.stderr ?? ""), stderr: res.stderr ?? "", raw: res.raw };
  }

  // A verbatim orchestration program with its log reason — AI Agent Forensics launch + manifest (#2690).
  // `quiet` drops -v for a program carrying a secret (the offline-collector launch, #3336).
  // `timeoutMs` for a longer orchestration program (the LTH artifact sync and notebook build).
  async runProgram(
    program: string,
    maxOutputBytes?: number,
    quiet = false,
    timeoutMs?: number,
  ): Promise<{ rows: unknown[]; reason: string; raw?: string }> {
    return this.runRawLogged(program, maxOutputBytes ?? this.collectCap(), timeoutMs, quiet);
  }

  // The larger stdout cap to use for bundle-hunt collection (rows + uploaded JSON), falling back to the
  // interactive cap when unset.
  private collectCap(): number {
    return this.config.collectMaxOutputBytes || this.config.maxOutputBytes;
  }

  // The big cap is for INGESTION only: these methods also serve the auto-polled dashboard tables.
  private rowCap(collect: boolean): number {
    return (collect && this.config.collectMaxRows) || this.config.maxRows;
  }

  // Run analyst pivot VQL server-side (split into statements). Kept for ad-hoc/server-scoped queries;
  // the dashboard hunt flow uses launchHunt() instead so queries run on the endpoints.
  async run(vql: string): Promise<VelociraptorRunResult> {
    const statements = splitVqlStatements(vql);
    if (statements.length === 0)
      throw new Error("No runnable VQL found (the query is empty or only comments)");
    const { rows } = await this.runner(statements, {
      timeoutMs: this.config.timeoutMs,
      maxOutputBytes: this.config.maxOutputBytes,
    });
    return this.cap(rows);
  }

  // Launch a HUNT that runs the pivot VQL on ALL enrolled clients: package the (comment-stripped)
  // pivots as a CLIENT artifact, then create the hunt. Returns the hunt id; results arrive
  // asynchronously as endpoints check in (read them with huntResults()).
  async launchHunt(
    vql: string,
    description: string,
    opts: { expirySeconds?: number } = {},
  ): Promise<HuntLaunchResult> {
    const statements = splitVqlStatements(sanitizeVqlDurations(vql));
    if (statements.length === 0)
      throw new Error("No runnable VQL found (the query is empty or only comments)");
    const sources = statements.map((_, i) => `Pivot${i}`);
    const render = (n: string) => buildHuntArtifact(n, statements, sources, description);
    const name = tempArtifactName("Custom.Hunt.Companion.", oneLine(description), render);
    const yaml = render(name);
    // Relative expiry: `now()` is epoch seconds in this codebase's VQL usage (see sanitizeVqlDurations),
    // so `now() + <sec>` is the expiry timestamp hunt() wants. Defaults to one hour when unset.
    const expires = normalizeHuntExpirySeconds(opts.expirySeconds);
    const program =
      `LET def = '''${yaml}'''\n` +
      `LET _set <= artifact_set(definition=def)\n` +
      `SELECT hunt(description='${oneLine("DFIR Companion: " + description)}', artifacts='${name}', expires=now() + ${expires}) AS Hunt FROM scope()`;
    const { hunt, huntId } = await launchTracked(this.opts.tempArtifacts, this, { name, yaml }, async () => {
      const { rows, reason } = await this.runRawLogged(program);
      const hunt = (rows[0] as { Hunt?: Record<string, unknown> })?.Hunt ?? {};
      const huntId = String(hunt.HuntId ?? hunt.hunt_id ?? "");
      if (!HUNT_RE.test(huntId))
        throw new Error(noLaunchIdMessage("hunt", "ARTIFACT_WRITER and START_HUNT", reason));
      // One clock read for both stamps, so the expiry is exactly the requested window after launch (#3541).
      const now = Date.now();
      const [launchedAt, expiresAt] = [0, expires * 1000].map((d) => new Date(now + d).toISOString());
      return { result: { hunt, huntId }, record: { kind: "hunt", huntId, launchedAt, expiresAt } };
    });
    return {
      huntId,
      artifact: name,
      sources,
      state: String(hunt.state ?? hunt.State ?? "RUNNING"),
      guiUrl: this.huntGuiUrl(huntId),
    };
  }

  // Snapshot the whole enrolled fleet — client_id + hostname + fqdn + labels per client — so the Companion can
  // persist an INVENTORY and resolve a host → client_id from that file (robust + fast) instead of a
  // brittle live `clients(search=...)` lookup whose index tokenizes the hostname on dots. Metadata
  // only, so the per-query row cap is NOT applied (use the larger collect cap; a server can have many).
  async listClients(): Promise<VeloClientRecord[]> {
    return (await this.listClientSnapshot()).clients;
  }
  // The same read, plus whether it came back at the row limit and so may be missing clients (#2887).
  async listClientSnapshot(): Promise<snap.ClientSnapshot> {
    const sql = `SELECT client_id, os_info, last_seen_at, labels FROM clients() LIMIT ${snap.CLIENT_LOOKUP_LIMIT}`;
    return snap.clientSnapshot(await this.runRaw(sql, this.collectCap()));
  }

  // Launch the VQL as a COLLECTION on a known client_id (issue #70) — the inventory already resolved
  // the host → client_id, so this just packages the pivot(s) as a CLIENT artifact and `collect_client`
  // on that one client. clientId is CLIENT_RE-validated, so it's safe inside the VQL literal. The
  // resulting flow is reviewed in the Velociraptor GUI via the returned deep link.
  async collectOnClient(
    clientId: string,
    vql: string,
    description: string,
    hostname = "",
  ): Promise<CollectLaunchResult> {
    if (!CLIENT_RE.test(clientId)) throw new Error(`invalid Velociraptor client id "${clientId}"`);
    const statements = splitVqlStatements(sanitizeVqlDurations(vql));
    if (statements.length === 0)
      throw new Error("No runnable VQL found (the query is empty or only comments)");
    const sources = statements.map((_, i) => `Pivot${i}`);
    const render = (n: string) => buildHuntArtifact(n, statements, sources, description);
    const name = tempArtifactName("Custom.Collect.Companion.", oneLine(description), render);
    const yaml = render(name);
    const program =
      `LET def = '''${yaml}'''\n` +
      `LET _set <= artifact_set(definition=def)\n` +
      `SELECT collect_client(client_id='${clientId}', artifacts=['${name}']) AS Flow FROM scope()`;
    const flowId = await launchTracked(this.opts.tempArtifacts, this, { name, yaml }, async () => {
      const { rows, stderr } = await this.runRawLogged(program);
      const flow = (rows[0] as { Flow?: Record<string, unknown> })?.Flow ?? {};
      const flowId = String(flow.flow_id ?? flow.FlowId ?? flow.session_id ?? "");
      if (!FLOW_RE.test(flowId)) throw collectLaunchError(clientId, stderr); // #2986: not-known is definite
      return {
        result: flowId,
        record: { kind: "flow", clientId, flowId, launchedAt: new Date().toISOString() },
      };
    });
    return {
      clientId,
      flowId,
      hostname: hostname || clientId,
      artifact: name,
      sources,
      guiUrl: this.collectGuiUrl(clientId, flowId),
    };
  }

  // Read a single COLLECTION flow's result rows (issue #70) — the per-flow analog of huntResults(),
  // so the dashboard can show a collection's results inline (and auto-poll) instead of only deep-linking
  // to the GUI. Reads each named source via `source(client_id=, flow_id=, artifact='Custom.X/Pivot0')`
  // (same `artifact/source` addressing huntResults uses). All ids are validated to stay safe in the literals.
  async collectionResults(
    clientId: string,
    flowId: string,
    artifact: string,
    sources: string[] = [],
    where?: string,
    collect = false, // ingestion read: use the collection row cap, not the dashboard's view cap
  ): Promise<NewestRun> {
    if (!CLIENT_RE.test(clientId)) throw new Error("invalid client id");
    if (!FLOW_RE.test(flowId)) throw new Error("invalid flow id");
    const refs = artifactRefs(artifact, sources);
    const limit = this.rowCap(collect) + 1; // +1 so cap() flags truncation
    const at = `client_id='${clientId}', flow_id='${flowId}'`;
    const froms = refs.map((ref) => `source(${at}, artifact='${ref}')`);
    const program = cappedReadProgram(froms, sanitizeWhere(where), limit);
    const { rows, reason } = await this.ensured(refs, () => this.runRawLogged(program, this.collectCap()));
    return this.cap(rows, limit - 1, reason);
  }

  // The terminal STATE + error of a collection flow (issue #70). A flow can launch fine (a flow id is
  // returned) yet FAIL on the endpoint — e.g. the VQL passes an unknown plugin arg ("handles: Unexpected
  // arg process"). `flows(client_id=)` carries the per-flow `state` (RUNNING/FINISHED/ERROR) and, when
  // it errored, the message in `status`. So the dashboard can show the real failure instead of polling
  // "no results yet" forever. Returns `{ state: "" }` when the flow isn't found.
  async flowStatus(
    clientId: string,
    flowId: string,
  ): Promise<{ state: string; error: string; rows: number }> {
    if (!CLIENT_RE.test(clientId)) throw new Error("invalid client id");
    if (!FLOW_RE.test(flowId)) throw new Error("invalid flow id");
    const program = `SELECT state, status, total_collected_rows FROM flows(client_id='${clientId}') WHERE session_id='${flowId}' LIMIT 1`;
    const rows = await this.runRaw(program);
    const r = (rows[0] ?? {}) as { state?: unknown; status?: unknown; total_collected_rows?: unknown };
    const state = String(r.state ?? "").trim();
    const error = state.toUpperCase() === "ERROR" ? String(r.status ?? "").trim() : "";
    return { state, error, rows: Number(r.total_collected_rows ?? 0) || 0 };
  }

  // The hunt's own state (issue: 30s status polling) — is it still RUNNING, PAUSED, STOPPED, or
  // ARCHIVED, or has it been deleted entirely in Velociraptor? Mirrors flowStatus() but queries the
  // hunts() plugin by hunt_id instead of flows() by session_id. Returns null when Velociraptor has no
  // record of the hunt at all rather than an empty-state object, so callers can tell "gone" apart from
  // "state field came back blank" — though in practice a hunt DELETED from the Velociraptor GUI still
  // shows up here as ordinary STOPPED (confirmed against a live server); it does not disappear from
  // hunts(). `expires` (the hunt's own scheduled end, converted from Velociraptor's microsecond epoch
  // to ISO) lets a caller tell that apart from natural completion — see isHuntStoppedEarly().
  // `clients` is the hunt's client coverage (#1612), absent when the server reported no usable stats.
  async huntStatus(
    huntId: string,
  ): Promise<{ state: string; expires?: string; clients?: HuntClientCounts } | null> {
    if (!HUNT_RE.test(huntId)) throw new Error("invalid hunt id");
    const rows = await this.runRaw(
      `SELECT state, expires, stats FROM hunts() WHERE hunt_id='${huntId}' LIMIT 1`,
    );
    if (!rows.length) return null;
    const r = (rows[0] ?? {}) as { state?: unknown; expires?: unknown; stats?: unknown };
    const clients = parseHuntClientCounts(r.stats);
    const expiresMicros = Number(r.expires);
    const expires =
      Number.isFinite(expiresMicros) && expiresMicros > 0
        ? new Date(expiresMicros / 1000).toISOString()
        : undefined;
    return {
      state: String(r.state ?? "").trim(),
      ...(expires ? { expires } : {}),
      ...(clients ? { clients } : {}),
    };
  }

  async huntReachedClients(huntId: string): Promise<HuntReachedClient[] | undefined> {
    if (!HUNT_RE.test(huntId)) throw new Error("invalid hunt id");
    return parseReachedClients(await this.runRaw(reachedClientsVql(huntId), this.collectCap()));
  }

  // #2700: per-flow change metadata (a logged VQL error reads as unknown) and the ledger namespace.
  async huntFlowMeta(huntId: string): Promise<fpv.FlowMeta[] | undefined> {
    if (!HUNT_RE.test(huntId)) throw new Error("invalid hunt id");
    const r = await this.runRawLogged(fpv.huntFlowMetaVql(huntId), this.collectCap());
    return r.reason ? undefined : fpv.parseHuntFlowMeta(r.rows);
  }
  async flowMeta(clientId: string, flowId: string): Promise<fpv.FlowMeta[] | undefined> {
    if (!CLIENT_RE.test(clientId) || !FLOW_RE.test(flowId)) throw new Error("invalid client or flow id");
    const r = await this.runRawLogged(fpv.flowMetaVql(clientId, flowId));
    return r.reason ? undefined : fpv.parseFlowMeta(r.rows);
  }
  sourceNamespace = (): string => `${this.config.apiConfigPath}|${this.config.guiOrg?.trim() || "root"}`;

  // The artifacts an EXTERNAL hunt collected — so the Companion can read the results of a hunt it did
  // NOT launch (a Companion-launched hunt already stores its own artifact list). `start_request.artifacts`
  // is the hunt's configured artifact set. HUNT_RE-validated so the id is safe in the VQL literal. [] when
  // the hunt is unknown or carries no artifacts.
  async getHuntArtifacts(huntId: string): Promise<string[]> {
    if (!HUNT_RE.test(huntId)) throw new Error("invalid hunt id");
    const rows = await this.runRaw(
      `SELECT start_request.artifacts AS artifacts FROM hunts() WHERE hunt_id='${huntId}' LIMIT 1`,
    );
    const raw = (rows[0] as { artifacts?: unknown })?.artifacts;
    return Array.isArray(raw) ? raw.map((a) => String(a).trim()).filter(Boolean) : [];
  }

  // An external FLOW's collected artifacts + the HOST it ran on, so a GUI-launched collection can be
  // imported without having launched it. Reads flows(client_id=) for the artifact list (prefer
  // `artifacts_with_results` — the ones that actually produced output — else the requested
  // `request.artifacts`), and resolves the hostname with a TARGETED client_info(client_id=) lookup
  // (empty when the client isn't found) — the id is already known, so enumerating the whole fleet
  // via listClients() would parse a full inventory per import. client_info() is Velociraptor's
  // EXACT client-id lookup; clients(search=) has no `id:` term and would miss, so it is not used
  // here. CLIENT_RE/FLOW_RE-validated so both ids are safe in the literals.
  async getFlowInfo(clientId: string, flowId: string): Promise<{ artifacts: string[]; hostname: string }> {
    if (!CLIENT_RE.test(clientId)) throw new Error("invalid client id");
    if (!FLOW_RE.test(flowId)) throw new Error("invalid flow id");
    const rows = await this.runRaw(
      `SELECT artifacts_with_results, request.artifacts AS req_artifacts FROM flows(client_id='${clientId}') WHERE session_id='${flowId}' LIMIT 1`,
    );
    const r = (rows[0] ?? {}) as { artifacts_with_results?: unknown; req_artifacts?: unknown };
    const src =
      Array.isArray(r.artifacts_with_results) && r.artifacts_with_results.length
        ? r.artifacts_with_results
        : Array.isArray(r.req_artifacts)
          ? r.req_artifacts
          : [];
    const artifacts = src.map((a) => String(a).trim()).filter(Boolean);
    // client_info() is a VQL FUNCTION, not a row plugin, so it is projected via `FROM scope()`
    // (the same `SELECT fn(...) AS X FROM scope()` idiom this file uses for hunt()/collect_client())
    // rather than placed after FROM. It is the exact by-id lookup, so no fleet enumeration.
    const clientRows = await this.runRaw(
      `SELECT client_info(client_id='${clientId}') AS Info FROM scope() LIMIT 1`,
    );
    const rec = normalizeClientRow((clientRows[0] as { Info?: unknown } | undefined)?.Info);
    const hostname = (rec && rec.clientId === clientId && (rec.hostname || rec.fqdn)) || "";
    return { artifacts, hostname };
  }

  // Convenience: resolve a hostname LIVE (enumerate the fleet + match in TS, short-name ⇄ FQDN
  // tolerant) then collect on it. The server's collect route prefers the persisted inventory; this is
  // the no-inventory / programmatic / CLI path. The hostname is matched in TS — never embedded in VQL.
  async collectFromHost(hostname: string, vql: string, description: string): Promise<CollectLaunchResult> {
    const host = String(hostname ?? "").trim();
    if (!host) throw new Error("a target hostname is required for a single-endpoint collection");
    if (splitVqlStatements(sanitizeVqlDurations(vql)).length === 0)
      throw new Error("No runnable VQL found (the query is empty or only comments)");
    const fleet = await this.listClientSnapshot();
    const rec = matchClient(fleet.clients, host);
    if (!rec) throw new Error(snap.hostMissMessage(host, fleet.truncated));
    return this.collectOnClient(rec.clientId, vql, description, host);
  }

  // Read a hunt's collected results across its sources (combining all endpoints' rows). Validates the
  // ids to keep them safe inside the VQL string literals.
  async huntResults(
    huntId: string,
    artifact: string,
    sources: string[] = [],
    where?: string,
    collect = false, // ingestion read: use the collection row cap, not the dashboard's view cap
    order?: NewestOrder, // #1983: sorted newest-first; rows keep the key column (veloNewestRead.ts)
  ): Promise<NewestRun> {
    if (!HUNT_RE.test(huntId)) throw new Error("invalid hunt id");
    // Named sources are addressed as `artifact/source` (the `source=` param does NOT match them).
    const refs = artifactRefs(artifact, sources);
    // Optional analyst WHERE filter applied BEFORE the LIMIT, so noisy rows are dropped at the source
    // and the kept rows are the relevant ones (not the first N pre-filter). LIMIT at the source so a huge
    // result set (e.g. Hayabusa across a fleet) can't blow the stdout cap; maxRows+1 so cap() flags truncation.
    const limit = this.rowCap(collect) + 1;
    const froms = refs.map((ref) => `hunt_results(hunt_id='${huntId}', artifact='${ref}')`);
    const program = cappedReadProgram(froms, sanitizeWhere(where), limit, order);
    const timeout = order ? sortedReadTimeout(this.config.timeoutMs) : this.config.timeoutMs; // sort = full read
    const { rows, reason } = await this.ensured(refs, () =>
      this.runRawLogged(program, this.collectCap(), timeout),
    );
    return order ? sortNewest(rows, limit - 1, reason) : this.cap(rows, limit - 1, reason); // cut after the merge
  }

  // Read one hunt artifact's rows, recovering the multi-source case — artifactRefs.ts explains what
  // that is and how a whole THOR scan went missing through it.
  async huntArtifactRows(
    huntId: string,
    artifact: string,
    sources: string[] = [],
    where?: string,
    collect = false,
    order?: NewestOrder,
  ): ReturnType<typeof readHuntArtifactRows> {
    const read = (n: string, s: string[]) => this.huntResults(huntId, n, s, where, collect, order);
    const cat = () => this.listClientArtifacts(); // the MERGED two-read result obeys the cap too
    return readHuntArtifactRows(read, cat, artifact, sources, this.rowCap(collect), !!order);
  }

  // List the server's artifacts of a type — CLIENT (triage bundles) or CLIENT_EVENT (live-monitor
  // picker, #84). Metadata only, so no row cap. The type is filtered in TS, not VQL: versions report it
  // as `CLIENT_EVENT` / `client_event` / `Client Event`, and a VQL filter missed them (empty picker).
  // CACHED per type for ARTIFACT_CATALOG_TTL_MS (each read spawns a subprocess). `{ refresh: true }`
  // bypasses + repopulates — the picker's "Browse server artifacts" button and the run-bundle pre-flight.
  async listClientArtifacts(
    type: "client" | "client_event" = "client",
    opts: { refresh?: boolean } = {},
  ): Promise<VeloArtifactInfo[]> {
    const wanted = type === "client_event" ? "client_event" : "client";
    const hit = this.artifactCache.get(wanted);
    if (opts.refresh || !hit || Date.now() - hit.at >= ARTIFACT_CATALOG_TTL_MS) {
      const rows = this.fetchClientArtifacts(wanted);
      this.artifactCache.set(wanted, { at: Date.now(), rows });
      // Never serve a failure from cache: drop it (unless a newer fetch replaced it) so the next call retries.
      rows.catch(() => {
        if (this.artifactCache.get(wanted)?.rows === rows) this.artifactCache.delete(wanted);
      });
    }
    // Copy: callers must not be able to mutate the cached array shared with the next caller.
    return [...(await this.artifactCache.get(wanted)!.rows)];
  }

  // #2515: the catalog already fetched, never a new read (the AI preview); a failed fetch = none.
  async cachedClientArtifacts(): Promise<{ at: number; rows: VeloArtifactInfo[] } | undefined> {
    const hit = this.artifactCache.get("client");
    const rows = hit && (await hit.rows.catch(() => undefined));
    return hit && rows ? { at: hit.at, rows: [...rows] } : undefined;
  }

  // Drop the cached artifact catalog (one type, or all) so the next listClientArtifacts() re-queries.
  // For a config change there is nothing to call — reconnect builds a whole new client (cold cache).
  invalidateArtifactCache(type?: "client" | "client_event"): void {
    if (type) this.artifactCache.delete(type === "client_event" ? "client_event" : "client");
    else this.artifactCache.clear();
  }

  // The uncached catalog read behind listClientArtifacts(). `parameters` comes back too — the bundle
  // time scope maps one collection window onto each artifact's own date parameters, and it can only do
  // that from the server's own parameter metadata.
  private async fetchClientArtifacts(wanted: string): Promise<VeloArtifactInfo[]> {
    const rows = await this.runRaw(ARTIFACT_CATALOG_VQL, this.collectCap()); // projected: #3381
    const out: VeloArtifactInfo[] = [];
    for (const row of rows) {
      const r = normalizeCatalogRow(row as Record<string, unknown>);
      const name = String(r.name ?? "").trim();
      if (!name) continue;
      const t = String(r.type ?? "")
        .trim()
        .toLowerCase()
        .replace(/[\s-]+/g, "_");
      if (t !== wanted) continue;
      const tools = parseArtifactTools(r.tools);
      out.push({
        name,
        description: String(r.description ?? "")
          .replace(/[\r\n]+/g, " ")
          .trim()
          .slice(0, 300),
        parameters: parseArtifactParams(r.parameters),
        ...(tools.length ? { tools } : {}), // absent, not [], so a server with no tool metadata reads the same
        ...catalogSources(r.sources), // `sources` absent when every one is unnamed; see sourcesUnknown
      });
    }
    return out;
  }

  // The server's tool inventory, keyed by tool name — what each third-party tool's URL currently is and
  // whether the server holds the file. Separate from the artifact catalog on purpose: the catalog echoes
  // each artifact's YAML, while THIS is where an upload or a URL fix lands (see parseToolInventory).
  async listToolInventory(): Promise<Map<string, VeloArtifactTool>> {
    return parseToolInventory(await this.runRaw("SELECT name, url, hash FROM inventory()"));
  }

  // Diagnostics for the live-monitor features (#84) when the picker / auto-discovery come back empty
  // on a real server: the distinct artifact `type` strings + counts (so we can see the real casing),
  // the raw `get_client_monitoring()` rows (the configured monitoring table), and how many CLIENT_EVENT
  // artifacts matched. Each probe is independent — one failing doesn't abort the others. Localhost only.
  async diagnostics(): Promise<{
    artifactTypes: Record<string, number>;
    clientEventCount: number;
    monitoringState: unknown;
    errors: Record<string, string>;
  }> {
    const errors: Record<string, string> = {};
    const artifactTypes: Record<string, number> = {};
    let clientEventCount = 0;
    try {
      const rows = await this.runRaw("SELECT type FROM artifact_definitions()", this.collectCap());
      for (const row of rows) {
        const t = String((row as { type?: unknown }).type ?? "").trim();
        artifactTypes[t || "(empty)"] = (artifactTypes[t || "(empty)"] ?? 0) + 1;
        if (t.toLowerCase().replace(/[\s-]+/g, "_") === "client_event") clientEventCount++;
      }
    } catch (e) {
      errors.artifactTypes = (e as Error).message;
    }
    let monitoringState: unknown = null;
    try {
      monitoringState = await this.monitoringStateRaw();
    } catch (e) {
      errors.monitoringState = (e as Error).message;
    }
    return { artifactTypes, clientEventCount, monitoringState, errors };
  }

  // Run the "configured client-event artifacts" VQL and return the RAW rows — used for diagnostics when
  // the monitoring-table read comes back empty, so the analyst's server log shows the actual proto
  // shape (and what to put in DFIR_VELOCIRAPTOR_MONITORED_VQL). Never throws past runRaw.
  async monitoringStateRaw(): Promise<unknown[]> {
    const program =
      this.config.monitoredVql && this.config.monitoredVql.trim()
        ? this.config.monitoredVql
        : DEFAULT_MONITORED_VQL;
    return this.runRaw(program);
  }

  // Read a CLIENT_EVENT (monitoring) artifact's rows over [startEpoch, endEpoch] (epoch seconds) — the
  // live-monitor poller's read step (#84). `clientId` is either a real client (`C....`) or the
  // ALL_CLIENTS sentinel (`*`) to read across EVERY enrolled client in one pass (the all-clients VQL
  // iterates `clients()` itself, so no client id is interpolated). Like collectionResults/huntResults,
  // all interpolated values are validated/bounded so they're safe inside the VQL literals: the artifact
  // name matches its charset regex and the times are coerced to non-negative integers. Uses the larger
  // collect cap (monitoring bursts — especially fleet-wide — can be large) and the row cap.
  async monitorResults(
    clientId: string,
    artifact: string,
    startEpoch: number,
    endEpoch: number,
  ): Promise<VelociraptorRunResult> {
    const all = clientId === ALL_CLIENTS;
    if (!all && !CLIENT_RE.test(clientId)) throw new Error("invalid client id");
    if (!ARTIFACT_RE.test(artifact)) throw new Error("invalid artifact name");
    const start = Math.max(0, Math.floor(Number(startEpoch) || 0));
    const end = Math.max(start, Math.floor(Number(endEpoch) || 0));
    const limit = this.config.maxRows + 1; // +1 so cap() flags truncation
    const template = all
      ? this.config.monitorAllVql && this.config.monitorAllVql.trim()
        ? this.config.monitorAllVql
        : DEFAULT_MONITOR_ALL_VQL
      : this.config.monitorVql && this.config.monitorVql.trim()
        ? this.config.monitorVql
        : DEFAULT_MONITOR_VQL;
    const program = template
      .split("__CLIENT_ID__")
      .join(all ? "" : clientId)
      .split("__ARTIFACT__")
      .join(artifact)
      .split("__START__")
      .join(String(start))
      .split("__END__")
      .join(String(end))
      .split("__LIMIT__")
      .join(String(limit));
    return this.cap(await this.runRaw(program, this.collectCap()));
  }

  // List the client-event artifacts ALREADY enabled in Velociraptor's client monitoring table (#84
  // follow-up — "auto-listen to what's already configured"). Reads GetClientMonitoringState() (the
  // all-clients monitoring table by default; override with DFIR_VELOCIRAPTOR_MONITORED_VQL for a
  // version where the proto differs or to include label-scoped tables). Returns de-duplicated artifact
  // names; empty list (not a throw) when nothing is configured, so the caller can degrade gracefully.
  async listMonitoredArtifacts(): Promise<string[]> {
    return extractMonitoredArtifacts(await this.monitoringStateRaw());
  }

  // Launch a HUNT that collects a CHOSEN SET of existing artifacts (a saved bundle) across the fleet,
  // optionally scoped by include/exclude labels + OS. `opts.timeoutSeconds` overrides Velociraptor's
  // default per-collection timeout (600s) — some artifacts (e.g. THOR via Generic.Scanner.ThorZIP) run
  // longer. Artifact names are validated (no VQL injection); labels are sanitized to a safe charset.
  // Results arrive asynchronously — collect with huntResultsByArtifact() after a delay.
  // What the analyst must know about where a launched hunt goes (#3387): an OS left out for labels,
  // and a stored condition that differs from the request. A failed read-back adds nothing.
  private async huntTargetNotes(huntId: string, plan: tgt.HuntTargetPlan): Promise<string[]> {
    const notes = plan.osLeftOut ? [tgt.osLeftOutNote(plan.osLeftOut)] : [];
    if (!plan.include.length && !plan.exclude.length) return notes;
    const rows = await this.runRaw(tgt.huntConditionVql(huntId)).catch(() => []);
    const problem = tgt.huntConditionProblem(rows, plan);
    return problem ? [...notes, problem] : notes;
  }

  async launchArtifactHunt(
    artifacts: string[],
    description: string,
    target: HuntTarget = {},
    opts: {
      timeoutSeconds?: number;
      cpuLimit?: number; // the hunt's CPU Limit Percent (1..100); unset = no limit
      params?: Record<string, Record<string, string>>;
      paramCheck?: HuntSpecCheck; // the bundle pre-flight: what it left out, and each artifact's parameters
      expirySeconds?: number;
    } = {},
  ): Promise<ArtifactHuntLaunchResult> {
    const names = (artifacts ?? []).map((a) => String(a ?? "").trim()).filter(Boolean);
    if (names.length === 0) throw new Error("no artifacts to hunt");
    for (const n of names) {
      if (!ARTIFACT_RE.test(n)) throw new HuntSpecError(`invalid artifact name: ${n}`);
    }
    const expires = normalizeHuntExpirySeconds(opts.expirySeconds); // relative; defaults to one hour
    const clauses = [
      `description='${oneLine("DFIR Companion: " + description)}'`,
      `artifacts=[${names.map((n) => `'${n}'`).join(", ")}]`,
      `expires=now() + ${expires}`,
    ];
    const targeting = tgt.huntTargetClauses(target); // labels win over the OS (#3387)
    clauses.push(...targeting.clauses);
    const timeout = Number(opts.timeoutSeconds);
    if (Number.isFinite(timeout) && timeout > 0) clauses.push(`timeout=${Math.floor(timeout)}`); // collection timeout (s)
    const cpu = normalizeCpuLimitPercent(opts.cpuLimit); // a number only — never raw input in VQL
    if (cpu !== undefined) clauses.push(`cpu_limit=${cpu}`);
    const spec = buildHuntSpec(names, opts.params, opts.paramCheck); // per-artifact parameters (e.g. Hayabusa RuleLevel/RuleStatus)
    if (spec) clauses.push(spec);
    const program = `SELECT hunt(${clauses.join(", ")}) AS Hunt FROM scope()`;
    const { rows, reason } = await this.runRawLogged(program);
    const hunt = (rows[0] as { Hunt?: Record<string, unknown> })?.Hunt ?? {};
    const huntId = String(hunt.HuntId ?? hunt.hunt_id ?? "");
    if (!HUNT_RE.test(huntId)) throw new Error(noLaunchIdMessage("bundle hunt", "START_HUNT", reason));
    const targetNotes = await this.huntTargetNotes(huntId, targeting);
    return {
      huntId,
      targetNotes,
      artifacts: names,
      state: String(hunt.state ?? hunt.State ?? "RUNNING"),
      guiUrl: this.huntGuiUrl(huntId),
    };
  }

  // A hunt's results keyed by artifact name ({ "Windows.System.Pslist": [...rows] }). RESILIENT: one
  // artifact that fails (e.g. over the cap) goes to `skipped` and the rest still read. Only artifacts
  // with rows are in `results`; `unread`/`truncated` name the reads that were not complete (#1645).
  async huntResultsByArtifact(
    huntId: string,
    artifacts: string[],
    filters?: Record<string, string>,
    sourcesByArtifact?: Record<string, string[]>,
    collect = false, // ingestion read (import-external); the dashboard's own view keeps maxRows
  ): Promise<HuntResultsByArtifact> {
    if (!HUNT_RE.test(huntId)) throw new Error("invalid hunt id");
    // unread/truncated: reads that were not complete, so their silence is not absence (#1645).
    const out: HuntResultsByArtifact = { results: {}, skipped: [], unread: [], truncated: [] };
    for (const artifact of artifacts ?? []) {
      const name = String(artifact ?? "").trim();
      // isArtifactRef, not ARTIFACT_RE: a caller may pass an already source-qualified name, and this
      // pre-check must agree with the reader below or it rejects a ref the reader would have run.
      if (!isArtifactRef(name)) {
        out.skipped.push({ name: name || artifact, error: "invalid artifact name" });
        continue;
      }
      try {
        // Named sources are addressed as `artifact/source`. A Companion-launched fleet-hunt artifact
        // stores its rows under named sources (Pivot0…), so its results are 0 unless we pass them (the
        // cause of false "no evidence", #157). A BUNDLE artifact was assumed to always use a default
        // source — untrue for a multi-source one, which read as 0 rows the same silent way.
        const res = await this.huntArtifactRows(
          huntId,
          name,
          sourcesByArtifact?.[name] ?? [],
          filters?.[name],
          collect,
        );
        if (res.rows.length) out.results[name] = res.rows;
        if (res.sourcesUnknown) out.unread.push({ name, rows: res.rows.length });
        if (res.truncated) out.truncated.push({ name, kept: res.rows.length, total: res.total });
      } catch (e) {
        // oversized / slow / failed — keep going so the rest of the bundle still imports; the caller
        // logs + persists this reason so a silent per-artifact failure doesn't read as "only one artifact
        // collected" with no way to tell why.
        out.skipped.push({ name, error: (e as Error).message });
      }
    }
    return out;
  }

  // Read a hunt's uploaded JSON files (content included), so an artifact whose meaningful output is an
  // uploaded report (e.g. THOR/Hayabusa JSON) can be ingested. Best-effort and version-sensitive —
  // the caller should tolerate a throw (a wrong VQL for the server version) and fall back to rows.
  // Override the VQL with DFIR_VELOCIRAPTOR_UPLOAD_VQL. The hunt id is HUNT_RE-validated before
  // substitution, so interpolating it into the program is injection-safe.
  async huntUploads(huntId: string): Promise<HuntUpload[]> {
    if (!HUNT_RE.test(huntId)) throw new Error("invalid hunt id");
    await this.refuseExternalRetention({ huntId });
    const cap = this.collectCap();
    const template =
      this.config.uploadVql && this.config.uploadVql.trim() ? this.config.uploadVql : up.DEFAULT_UPLOAD_VQL;
    // __MAX_BYTES__ lets the VQL skip a single upload bigger than the cap at the source (so one huge
    // file doesn't blow the read); __HUNT_ID__ is the validated hunt id.
    const program = template.split("__HUNT_ID__").join(huntId).split("__MAX_BYTES__").join(String(cap));
    const rows = await this.runRaw(program, cap);
    const out: HuntUpload[] = [];
    for (const row of rows) {
      const r = row as { Name?: unknown; ClientId?: unknown; Content?: unknown; Path?: unknown };
      const content = typeof r.Content === "string" ? r.Content : "";
      if (!content.trim()) continue;
      out.push({
        name: String(r.Name ?? r.Path ?? "upload.json"),
        clientId: String(r.ClientId ?? ""),
        content,
      });
    }
    return out;
  }

  // An AI Agent Forensics run's uploads are never read, whatever the caller or override VQL (#2690). Fail closed.
  private async refuseExternalRetention(target: Parameters<typeof up.externalRetentionProbe>[0]) {
    const probe = await this.runRawLogged(up.externalRetentionProbe(target)).catch((e: Error) => e);
    if (probe instanceof Error) throw new up.ExternalRetentionError(probe.message);
    const v = up.classifyRetentionProbe(probe.rows, probe.reason);
    if (v.verdict !== "clear") throw new up.ExternalRetentionError(v.verdict === "unknown" ? v.why : "");
  }

  // Read ONE external flow's uploaded text-report files (content included) — the flow-scoped
  // analogue of huntUploads(), for a flow that isn't part of a hunt (no hunt_flows() to walk). Same
  // best-effort contract: the caller tolerates a throw and treats it as "no uploads found this way".
  // Override the VQL with DFIR_VELOCIRAPTOR_FLOW_UPLOAD_VQL. clientId/flowId are CLIENT_RE/FLOW_RE-
  // validated before substitution, so interpolating them into the program is injection-safe.
  async flowUploads(clientId: string, flowId: string): Promise<HuntUpload[]> {
    if (!CLIENT_RE.test(clientId)) throw new Error("invalid client id");
    if (!FLOW_RE.test(flowId)) throw new Error("invalid flow id");
    await this.refuseExternalRetention({ clientId, flowId });
    const cap = this.collectCap();
    const template =
      this.config.flowUploadVql && this.config.flowUploadVql.trim()
        ? this.config.flowUploadVql
        : up.DEFAULT_FLOW_UPLOAD_VQL;
    const program = template
      .split("__CLIENT_ID__")
      .join(clientId)
      .split("__FLOW_ID__")
      .join(flowId)
      .split("__MAX_BYTES__")
      .join(String(cap));
    const rows = await this.runRaw(program, cap);
    const out: HuntUpload[] = [];
    for (const row of rows) {
      const r = row as { Name?: unknown; ClientId?: unknown; Content?: unknown; Path?: unknown };
      const content = typeof r.Content === "string" ? r.Content : "";
      if (!content.trim()) continue;
      out.push({
        name: String(r.Name ?? r.Path ?? "upload.json"),
        clientId: String(r.ClientId ?? clientId),
        content,
      });
    }
    return out;
  }
}

// Build a config from env, or null when not configured (DFIR_VELOCIRAPTOR_API_CONFIG unset).
export function loadVelociraptorConfig(env: NodeJS.ProcessEnv = process.env): VelociraptorApiConfig | null {
  const apiConfigPath = env.DFIR_VELOCIRAPTOR_API_CONFIG?.trim();
  if (!apiConfigPath) return null;
  return {
    apiConfigPath,
    binary: env.DFIR_VELOCIRAPTOR_BINARY?.trim() || "velociraptor",
    timeoutMs: Number(env.DFIR_VELOCIRAPTOR_TIMEOUT_MS) || 60_000,
    maxRows: Number(env.DFIR_VELOCIRAPTOR_MAX_ROWS) || 1000,
    maxOutputBytes: Number(env.DFIR_VELOCIRAPTOR_MAX_OUTPUT) || 50 * 1024 * 1024,
    // 400 MB: below Node's ~512 MB max string length (the bytes decode into one string), with
    // headroom for the parsed rows that sit in memory beside it.
    collectMaxOutputBytes: Number(env.DFIR_VELOCIRAPTOR_COLLECT_MAX_OUTPUT) || 400 * 1024 * 1024,
    collectMaxRows: Number(env.DFIR_VELOCIRAPTOR_COLLECT_MAX_ROWS) || 100_000,
    guiUrl: env.DFIR_VELOCIRAPTOR_GUI_URL?.trim() || undefined,
    guiOrg: env.DFIR_VELOCIRAPTOR_ORG?.trim() || "root",
    uploadVql: env.DFIR_VELOCIRAPTOR_UPLOAD_VQL?.trim() || undefined,
    flowUploadVql: env.DFIR_VELOCIRAPTOR_FLOW_UPLOAD_VQL?.trim() || undefined,
    monitorVql: env.DFIR_VELOCIRAPTOR_MONITOR_VQL?.trim() || undefined,
    monitorAllVql: env.DFIR_VELOCIRAPTOR_MONITOR_ALL_VQL?.trim() || undefined,
    monitoredVql: env.DFIR_VELOCIRAPTOR_MONITORED_VQL?.trim() || undefined,
  };
}

// Construct a client when configured, else undefined (mirrors buildIrisClient()).
export function buildVelociraptorClient(
  env: NodeJS.ProcessEnv = process.env,
  tempArtifacts?: TempArtifactRegistry, // the server set's registry (#3334); absent = nothing recorded
): VelociraptorClient | undefined {
  const config = loadVelociraptorConfig(env);
  return config ? new VelociraptorClient(config, spawnVqlRunner(config), { tempArtifacts }) : undefined;
}
