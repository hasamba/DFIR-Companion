// Operator-facing Health / Diagnostics (#118). PURE logic only — no I/O, no network.
// The route in server.ts gathers the raw inputs (disk stats, case list, in-memory queue
// state, import audit timestamps) and feeds them to these functions, which aggregate,
// classify, and REDACT them into a shareable report. Keeping the transforms pure makes the
// whole surface unit-testable without spinning up a server or touching the filesystem.
import type { ImportDebugSummary } from "./importDebugTypes.js";
import {
  AI_ROLE_LABELS,
  activeAiRoleDestinations,
  externalAiRoles,
  presidioDestination,
  visionAiIsLocal,
  type AiRoleDestination,
} from "./localAiProvider.js";
import { visionEnv } from "../config/aiEnv.js";
import type { DiskStats, DiskWarningLevel, DiskWarnThresholds } from "./diskWarn.js";
import type { ImporterLoadError } from "./importerStore.js";
import type { EvidenceIntegrityStatus } from "./custodyIntegrity.js";
import type { OperationalDiagnostics } from "./operationalDiagnostics.js";
import { smallTaskModels, type SmallTask } from "../config/smallTaskModels.js";
import { watsonDiagnostics, watsonDiagnosticsLine, type WatsonDiagnostics } from "./watsonDiagnostics.js";
import {
  aiRestartPending,
  liveAiRoleDestinations,
  livePresidioDestinations,
  type AiStartupSnapshot,
} from "./aiRestartPending.js";

/** Human-readable byte size (binary units, 1 decimal place under 100). */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KB", "MB", "GB", "TB", "PB"];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

/** Compact age like "3m", "2h", "5d" from a millisecond duration (negative → "0s"). */
export function formatAge(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "0s";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

// ── AI config sanity (REDACTED — never carries an API key) ──────────────────────────────
// Non-secret config only: provider names, model ids, base URLs, numeric bounds. API keys (DFIR_VISION_KEY
// etc.) are deliberately NOT read, so they can never leak into the payload or the copy-to-clipboard blob.
export interface AiDiagnostics {
  configured: boolean;
  provider: string | null;
  model: string | null;
  synthModel: string | null;
  secondOpinionModel: string | null;
  refereeModel: string | null; // who judges the 2nd-opinion deltas (#1466); null when 2nd opinion is off
  velociraptorModel: string | null;
  // The model each small task runs on (#2593) — light-task model, synthesis, or the VQL hunt model.
  smallTaskModels: Record<SmallTask, string>;
  baseUrl: string | null;
  imageDetail: string;
  timeoutMs: number;
  maxTokens: number;
  contextTokens: number;
  anonymizeDefault: boolean;
  // Watson's own connection when it differs from synthesis (U2); null when it uses synthesis's.
  watson: WatsonDiagnostics | null;
  // #3115: true only when EVERY AI role that can send case data (vision, synthesis, Watson, VQL hunts
  // and each opt-in role in use) is on this machine. False when no role is configured at all.
  local: boolean;
  // The screenshot model's own locality — the "Provider" row's badge. Not the OPSEC answer; `local` is.
  visionLocal: boolean;
  // The roles that can send case data off this machine, in analyst words ("synthesis", "Watson", …).
  // While a restart is pending (#3121) these are the roles sending off-box NOW: the startup pipeline's.
  externalRoles: string[];
  // #3121: saved AI settings differ from the ones the running pipeline was built with. While true,
  // `local` is false — the "stays on this machine" assurance waits for a restart.
  restartPending: boolean;
}

/** A small subset of process.env — only the readable, NON-secret AI config keys. */
export type EnvLike = Record<string, string | undefined>;

function num(v: string | undefined, fallback: number): number {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function orNull(v: string | undefined): string | null {
  return (v ?? "").trim() || null;
}

// buildAiDiagnostics: the redacted AI-config view, NEVER secrets. `configured` mirrors startServer: a
// provider name AND a model are the minimum (a key may legitimately be absent for a local Ollama).
// The 2nd-opinion referee as the analyst reads it (#1466): blank/same-as-a → model A, same-as-b →
// model B, anything else → that model. Null when the feature itself is off.
function refereeModelLabel(env: NodeJS.ProcessEnv, modelA: string | null): string | null {
  const modelB = orNull(env.DFIR_AI_SECOND_OPINION_MODEL);
  if (!modelB) return null;
  const choice = (env.DFIR_AI_RECONCILE_MODEL ?? "").trim();
  const alias = choice.toLowerCase();
  if (!choice || alias === "same-as-a") return `model A (${modelA ?? "?"})`;
  if (alias === "same-as-b") return `model B (${modelB})`;
  // A custom model with no provider anywhere cannot be built (composition/aiProviders.ts
  // resolveRefereeModel → undefined) and the run falls back to model A — say so here too.
  const provider = env.DFIR_AI_RECONCILE_PROVIDER?.trim() || visionEnv(env, "PROVIDER");
  if (!provider) return `model A (${modelA ?? "?"}) — "${choice}" has no provider, so it is not used`;
  return choice;
}

// `extraRoles`: roles resolved outside this layer (Jev, MCP investigations — routes/diagnosticsReport.ts
// passes them in). #3122: a Presidio analyzer off this machine is counted here, from the env.
// `startup`: what the running pipeline was built from (#3121); absent in a bare test app.
export function buildAiDiagnostics(
  env: EnvLike,
  extraRoles: readonly AiRoleDestination[] = [],
  startup?: AiStartupSnapshot,
): AiDiagnostics {
  // Vision/screenshot config: DFIR_VISION_* (legacy DFIR_AI_* honored as a fallback via visionEnv).
  const provider = orNull(visionEnv(env, "PROVIDER"));
  const model = orNull(visionEnv(env, "MODEL"));
  const baseUrl = orNull(visionEnv(env, "BASE_URL"));
  const watson = watsonDiagnostics(env);
  // #3121: while a saved AI change waits for a restart, the startup-built roles (Presidio included —
  // its client is built at startup too) are the ones that send; Watson is rebuilt per message.
  const restartPending = aiRestartPending(startup, env);
  const roles = restartPending ? liveAiRoleDestinations(startup, env) : activeAiRoleDestinations(env);
  const presidio = restartPending ? livePresidioDestinations(startup, env) : presidioDestination(env);
  const destinations = [...roles, ...extraRoles, ...presidio];
  const external = externalAiRoles(destinations, env);
  return {
    configured: Boolean(provider && model),
    provider,
    model,
    synthModel: orNull(env.DFIR_AI_SYNTH_MODEL) ?? model,
    secondOpinionModel: orNull(env.DFIR_AI_SECOND_OPINION_MODEL),
    refereeModel: refereeModelLabel(env, orNull(env.DFIR_AI_SYNTH_MODEL) ?? model),
    velociraptorModel: orNull(env.DFIR_AI_VELO_MODEL),
    smallTaskModels: smallTaskModels(env),
    baseUrl,
    imageDetail: orNull(visionEnv(env, "IMAGE_DETAIL")) ?? "high",
    timeoutMs: num(env.DFIR_AI_TIMEOUT_MS, 900_000),
    maxTokens: num(env.DFIR_AI_MAX_TOKENS, 16_000),
    contextTokens: num(env.DFIR_AI_CONTEXT_TOKENS, 128_000),
    anonymizeDefault: (env.DFIR_ANONYMIZE ?? "on").toLowerCase() !== "off",
    watson,
    local: !restartPending && destinations.length > 0 && external.length === 0,
    visionLocal: visionAiIsLocal(env),
    externalRoles: external.map((role) => AI_ROLE_LABELS[role]),
    restartPending,
  };
}

// ── Importer health ─────────────────────────────────────────────────────────────────────
export interface ImportAttemptStats {
  total: number;
  last24h: number;
  last7d: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Bucket import-attempt timestamps (ms) into 24h / 7d / all-time counts. */
export function summarizeImportAttempts(importedAtMs: readonly number[], now: number): ImportAttemptStats {
  let last24h = 0;
  let last7d = 0;
  for (const t of importedAtMs) {
    if (!Number.isFinite(t)) continue;
    const age = now - t;
    if (age <= DAY_MS) last24h++;
    if (age <= 7 * DAY_MS) last7d++;
  }
  return { total: importedAtMs.length, last24h, last7d };
}

// A recorded importer failure (in-memory ring; resets on restart). `kind` is the detected
// import format ("siem", "csv", …); `error` is the failure message.
export interface ImporterFailure {
  at: string; // ISO-8601
  caseId: string;
  kind: string;
  filename: string;
  error: string;
  // What the importer decided before it failed (#1736) — already sanitized; see importDebug.ts.
  importer?: ImportDebugSummary;
}

// A recorded background AI failure (analysis/synthesis), classified by ProviderError kind
// when available ("auth" | "billing" | "rate_limit" | "timeout" | "transport" | "context" |
// "other"), else "other".
export interface AiError {
  at: string; // ISO-8601
  caseId: string;
  phase: string; // "extracting" | "synthesizing" | "import" | …
  kind: string;
  detail: string;
}

/** Count AI errors by their classified kind, most-frequent first. */
export function countByKind(errors: readonly AiError[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const e of errors) out[e.kind] = (out[e.kind] ?? 0) + 1;
  return out;
}

// ── Per-importer health (#84) ───────────────────────────────────────────────────────────
// A single per-importer breakdown consolidating the three places import health was previously
// split across: aggregate attempts (above), per-case import-meta, and registry load-errors
// (importerStore.ts). In-memory, per-importer-id; resets on restart like the rings above —
// updated by dispatchImport's custom-importer branch (server.ts) after every run.
export interface ImporterRunStat {
  lastRunAt: string; // ISO-8601
  lastStatus: "ok" | "error";
  total: number; // records found in the container (last run)
  kept: number; // events emitted (last run)
  dropped: number; // records not represented (last run)
  lastError: string | null;
}

// One row of the diagnostics per-importer table: static registry meta + live run stats merged.
// An importer that loaded but never ran shows null stat fields rather than being omitted — the
// analyst should see it's registered but idle, not silently absent from the table.
export interface ImporterHealth {
  id: string;
  label: string;
  file: string;
  priority: number;
  lastRunAt: string | null;
  lastStatus: "ok" | "error" | null;
  total: number | null;
  kept: number | null;
  dropped: number | null;
  lastError: string | null;
}

/** Merge custom-importer registry meta with their live run stats into the per-importer table. */
export function summarizeImporterHealth(
  meta: readonly { id: string; label: string; file: string; priority: number }[],
  runStats: ReadonlyMap<string, ImporterRunStat>,
): ImporterHealth[] {
  return meta.map((m) => {
    const s = runStats.get(m.id);
    return {
      id: m.id,
      label: m.label,
      file: m.file,
      priority: m.priority,
      lastRunAt: s?.lastRunAt ?? null,
      lastStatus: s?.lastStatus ?? null,
      total: s?.total ?? null,
      kept: s?.kept ?? null,
      dropped: s?.dropped ?? null,
      lastError: s?.lastError ?? null,
    };
  });
}

// ── Cases overview & on-demand size scan ────────────────────────────────────────────────
export interface CaseSize {
  caseId: string;
  bytes: number;
}

export interface ScannedFile {
  caseId: string;
  path: string; // relative to the case dir
  bytes: number;
}

export interface SizeReport {
  totalBytes: number;
  cases: CaseSize[]; // largest first
  largestFiles: Array<{ caseId: string; path: string; bytes: number }>; // largest first
  lockedCases: number; // cases whose filenames were withheld because the case is locked (#250)
}

/**
 * Aggregate a flat list of scanned files into total bytes, per-case sizes (largest first),
 * and the top-N largest individual files. Pure — the recursive walk that produces the file
 * list lives in the route (compute-on-demand, so the default diagnostics load stays cheap).
 *
 * `withheldCaseIds` names cases that are password-protected and NOT unlocked for this caller: their
 * bytes still count toward the totals (an aggregate, and the case ids are already public via
 * GET /cases) but their per-file entries are dropped from `largestFiles`. Evidence FILENAMES are
 * case content — victim names, malware names, the shape of the investigation — so they belong
 * behind the same lock as the case itself (#250).
 */
export function aggregateCaseSizes(
  files: readonly ScannedFile[],
  topN = 10,
  withheldCaseIds: ReadonlySet<string> = new Set(),
): SizeReport {
  const byCase = new Map<string, number>();
  let totalBytes = 0;
  for (const f of files) {
    const b = Number.isFinite(f.bytes) && f.bytes > 0 ? f.bytes : 0;
    totalBytes += b;
    byCase.set(f.caseId, (byCase.get(f.caseId) ?? 0) + b);
  }
  const cases = [...byCase.entries()]
    .map(([caseId, bytes]) => ({ caseId, bytes }))
    .sort((a, b) => b.bytes - a.bytes);
  const largestFiles = [...files]
    .filter((f) => Number.isFinite(f.bytes) && f.bytes > 0 && !withheldCaseIds.has(f.caseId))
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, Math.max(0, topN))
    .map((f) => ({ caseId: f.caseId, path: f.path, bytes: f.bytes }));
  // Count only cases that actually contributed bytes — a withheld id with nothing scanned under it
  // would otherwise inflate the "n locked" note the dashboard shows.
  const lockedCases = [...withheldCaseIds].filter((id) => byCase.has(id)).length;
  return { totalBytes, cases, largestFiles, lockedCases };
}

// ── The full diagnostics report ─────────────────────────────────────────────────────────
export interface QueueDiagnostics {
  bufferedCaptures: number; // screenshots buffered, not yet analyzed
  casesBuffering: number;
  oldestBufferedAgeMs: number | null;
  synthInFlight: number; // synthesis runs currently executing
  pendingAnalysisCases: number; // cases with a pending_analysis.json failure marker
}

export interface DiskDiagnostics extends DiskStats {
  level: DiskWarningLevel;
  thresholds: DiskWarnThresholds;
}

// NOTE: deliberately carries NO casesRoot / absolute filesystem path (#250). /diagnostics is an
// unauthenticated route, so the cases-root path would be free reconnaissance for any file-targeting
// attack. The operator configured DFIR_CASES_ROOT and already knows it; the client never needs it.
export interface DiagnosticsReport {
  generatedAt: string; // ISO-8601
  uptimeMs: number;
  operational?: OperationalDiagnostics;
  disk: DiskDiagnostics;
  cases: { count: number; open: number; closed: number; archived: number };
  queue: QueueDiagnostics;
  ai: AiDiagnostics & { recentErrors: AiError[]; errorCounts: Record<string, number> };
  importers: {
    attempts: ImportAttemptStats;
    recentFailures: ImporterFailure[];
    customImporters: number;
    perImporter: ImporterHealth[]; // per-custom-importer breakdown (#84)
    loadErrors: ImporterLoadError[]; // malformed *.json specs (importerStore.loadAll), shown alongside
  };
  backups: {
    enabled: boolean;
    totalCount: number;
    totalBytes: number;
    retain: number;
    /** Per-case byte budget (DFIR_STATE_BACKUP_MAX_BYTES); 0 = no byte cap (#295). */
    maxBytes: number;
    /** Cases still over that budget after pruning, because only exempt backups remain (#295). */
    overBudgetCases: number;
  };
  /** Result of the last periodic re-verification of stored evidence (#231). */
  evidenceIntegrity: EvidenceIntegrityStatus;
}

/**
 * Render a redacted, shareable plain-text blob for the "Copy diagnostics to clipboard"
 * button. Inputs are already redacted (no keys / PII); this is purely a formatter, so the
 * copied text can never contain anything the JSON report didn't.
 */
/** #3115: whether case data can leave this machine, and through which roles. Null when no role is set up. */
function caseDataLine(
  ai: Pick<AiDiagnostics, "local" | "externalRoles"> & Partial<Pick<AiDiagnostics, "restartPending">>,
): string | null {
  // A report assembled without the role list (an older or partial report) gets no case-data line.
  const external: readonly string[] = Array.isArray(ai.externalRoles) ? ai.externalRoles : [];
  // #3121: the running pipeline still holds its startup settings — never the local assurance then.
  if (ai.restartPending) {
    const leaving = external.length ? `; can leave this machine now — ${external.join(", ")}` : "";
    return `  case data: restart pending — saved AI settings take effect after a restart${leaving}`;
  }
  if (ai.local) return "  case data: stays on this machine";
  if (!external.length) return null;
  return `  case data: can leave this machine — ${external.join(", ")}`;
}

export function buildDiagnosticsText(r: DiagnosticsReport): string {
  const lines: string[] = [];
  lines.push("=== DFIR Companion — Diagnostics ===");
  lines.push(`generated:   ${r.generatedAt}`);
  lines.push(`uptime:      ${formatAge(r.uptimeMs)}`);
  lines.push("");
  lines.push("-- Disk --");
  lines.push(
    `  ${formatBytes(r.disk.freeBytes)} free of ${formatBytes(r.disk.totalBytes)} ` +
      `(${r.disk.usedPct.toFixed(1)}% used, level=${r.disk.level})`,
  );
  lines.push("");
  lines.push("-- Cases --");
  lines.push(`  ${r.cases.count} total (${r.cases.open} open, ${r.cases.closed} closed)`);
  lines.push("");
  lines.push("-- Queue / processing --");
  lines.push(`  buffered screenshots: ${r.queue.bufferedCaptures} across ${r.queue.casesBuffering} case(s)`);
  if (r.queue.oldestBufferedAgeMs != null)
    lines.push(`  oldest buffered:      ${formatAge(r.queue.oldestBufferedAgeMs)}`);
  lines.push(`  synthesis in flight:  ${r.queue.synthInFlight}`);
  lines.push(`  failed-analysis cases: ${r.queue.pendingAnalysisCases}`);
  lines.push("");
  lines.push("-- AI --");
  if (!r.ai.configured) {
    lines.push("  not configured");
  } else {
    lines.push(`  provider: ${r.ai.provider} (${r.ai.visionLocal ? "local" : "external"})`);
    lines.push(`  model:    ${r.ai.model}`);
    if (r.ai.synthModel && r.ai.synthModel !== r.ai.model) lines.push(`  synth:    ${r.ai.synthModel}`);
    if (r.ai.secondOpinionModel) lines.push(`  2nd-op:   ${r.ai.secondOpinionModel}`);
    if (r.ai.refereeModel) lines.push(`  referee:  ${r.ai.refereeModel}`);
    if (r.ai.watson) lines.push(watsonDiagnosticsLine(r.ai.watson));
    lines.push(`  VQL hunts:         ${r.ai.smallTaskModels["vql-hunt"]}`);
    lines.push(`  language hunts:    ${r.ai.smallTaskModels["language-hunt"]}`);
    lines.push(`  query translation: ${r.ai.smallTaskModels["query-translation"]}`);
    if (r.ai.baseUrl) lines.push(`  base URL: ${r.ai.baseUrl}`);
    lines.push(
      `  timeout:  ${r.ai.timeoutMs}ms · max tokens: ${r.ai.maxTokens} · context: ${r.ai.contextTokens}`,
    );
    lines.push(`  anonymize default: ${r.ai.anonymizeDefault ? "on" : "off"}`);
  }
  const caseData = caseDataLine(r.ai);
  if (caseData) lines.push(caseData);
  const counts = Object.entries(r.ai.errorCounts);
  if (counts.length) {
    lines.push(`  recent AI errors: ${counts.map(([k, n]) => `${k}=${n}`).join(", ")}`);
  }
  lines.push("");
  lines.push("-- Importers --");
  lines.push(
    `  attempts: ${r.importers.attempts.last24h} (24h) · ${r.importers.attempts.last7d} (7d) · ${r.importers.attempts.total} total`,
  );
  lines.push(`  custom importers loaded: ${r.importers.customImporters}`);
  if (r.importers.recentFailures.length) {
    lines.push(`  recent failures (${r.importers.recentFailures.length}):`);
    for (const f of r.importers.recentFailures.slice(0, 10)) {
      lines.push(`    [${f.at}] ${f.caseId} ${f.kind} ${f.filename}: ${f.error}`);
    }
  } else {
    lines.push("  recent failures: none");
  }
  if (r.importers.perImporter.length) {
    lines.push(`  per-importer health (${r.importers.perImporter.length}):`);
    for (const p of r.importers.perImporter) {
      const run = p.lastRunAt
        ? `${p.lastStatus} — ${p.kept ?? 0}/${p.total ?? 0} kept, ${p.dropped ?? 0} dropped, last run ${p.lastRunAt}`
        : "never run";
      lines.push(`    ${p.id} (${p.label}): ${run}`);
      if (p.lastError) lines.push(`      last error: ${p.lastError}`);
    }
  }
  if (r.importers.loadErrors.length) {
    lines.push(`  spec load errors (${r.importers.loadErrors.length}):`);
    for (const e of r.importers.loadErrors) {
      lines.push(`    ${e.file}: ${e.errors.map((x) => `${x.path}: ${x.message}`).join("; ")}`);
    }
  }
  lines.push("");
  lines.push("-- Evidence integrity --");
  lines.push(...evidenceIntegrityLines(r.evidenceIntegrity));
  return lines.join("\n");
}

/**
 * The custody sweep's headline. A failure leads the line rather than trailing an all-clear, because
 * this is the one section an operator scans for a reason to worry.
 */
function evidenceIntegrityLines(e: EvidenceIntegrityStatus): string[] {
  const lines: string[] = [];
  // State the triggers first. With the all-cases sweep off by default, "nothing verified yet" is
  // the normal state of a fresh install and must not read like a fault.
  const triggers = [
    e.verifyOnOpen ? `on case open (re-checked after ${formatAge(e.onOpenThrottleMs)})` : "",
    e.enabled ? `scheduled sweep of all cases every ${formatAge(e.intervalMs)}` : "",
  ].filter(Boolean);
  lines.push(triggers.length ? `  verifies: ${triggers.join("; ")}` : "  verification is switched off");

  if (!e.lastRunAt) {
    lines.push(triggers.length ? "  no case verified yet this run" : "");
    return lines.filter(Boolean);
  }

  const ago = formatAge(Date.now() - Date.parse(e.lastRunAt));
  const scope = `across ${e.casesVerified} case(s)`;
  if (e.failedArtifacts > 0) {
    lines.push(
      `  last verified ${ago} ago — ${e.failedArtifacts} of ${e.artifacts} artifacts FAILED verification ${scope}`,
    );
  } else {
    lines.push(`  last verified ${ago} ago — all ${e.artifacts} artifacts OK ${scope}`);
  }
  if (e.chainBreaks > 0) lines.push(`  ${e.chainBreaks} custody-log chain break(s)`);
  if (e.problemCaseIds.length) lines.push(`  affected cases: ${e.problemCaseIds.join(", ")}`);
  return lines;
}
