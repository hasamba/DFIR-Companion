import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { isSeaRuntime } from "../serverAssets.js";
import { legacyVisionAlias, withVisionEnvAliases } from "../config/aiEnv.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { encodeEnvValue, parseEnvText } from "./envCodec.js";

const SECRET_SUFFIXES = ["_KEY", "_SECRET", "_PASSWORD", "_TOKEN"];

// Every .env write is owner-only (#3856): the file holds the provider API keys.
const ENV_FILE_MODE = { mode: 0o600 } as const;

// Keys that must NEVER be writable via POST /settings/env — changing them at runtime
// can redirect case data, disable security features, or hijack the AI endpoint.
const DENIED_ENV_KEYS = new Set([
  "DFIR_CASES_ROOT",
  "DFIR_ENV_FILE",
  "DFIR_HOST",
  "DFIR_PORT",
  "DFIR_DEMO_MODE",
  "DFIR_ANONYMIZE",
  "DFIR_ALLOWED_ORIGINS",
  // Same class of control as DFIR_ALLOWED_ORIGINS: these decide which hostnames the companion
  // answers to, so a writable one would let the dashboard re-open the DNS-rebinding hole (#280).
  "DFIR_ALLOWED_HOSTS",
  "DFIR_ALLOWED_HOST_SUFFIXES",
  "DFIR_LOG_DIR",
  "DFIR_AUTH_MODE",
  "DFIR_AUTH_DATA_DIR",
  "DFIR_AUTH_BOOTSTRAP_TOKEN",
  "DFIR_AUTH_COOKIE_SECURE",
  "DFIR_AUTH_SESSION_HOURS",
  "DFIR_AUTH_SESSION_MAX_HOURS",
  "DFIR_AUTH_OIDC_ISSUER",
  "DFIR_AUTH_OIDC_CLIENT_ID",
  "DFIR_AUTH_OIDC_CLIENT_SECRET",
  "DFIR_AUTH_OIDC_REDIRECT_URI",
  "DFIR_AUTH_OIDC_SCOPES",
  "DFIR_ALLOW_UNAUTHENTICATED_REMOTE",
  // Built-in HTTPS (#2285): which protocol the server speaks and with which certificate. A writable
  // one would let the dashboard downgrade itself to plain HTTP or swap the certificate.
  "DFIR_HTTPS",
  "DFIR_HTTPS_CERT",
  "DFIR_HTTPS_KEY",
  "DFIR_HTTPS_HOSTNAMES",
  "DFIR_HTTPS_PLAIN_HTTP",
  "DFIR_HTTPS_PLAIN_HTTP_PORT",
  "DFIR_HTTPS_PLAIN_HTTP_HOST",
  // The cloud vault key file (#2307): a writable path would let the dashboard move the key into the
  // data folder it is kept out of, or point it at a key it chose. Deployment-only.
  "DFIR_CLOUD_VAULT_KEY_FILE",
]);

/**
 * Which prefixes POST /settings/reload may re-read from the .env FILE into the live process.
 * Read by routes/caseLifecycle.ts, and kept HERE rather than there because it is the twin of
 * WRITABLE_ENV_PREFIXES below and the two are only comprehensible side by side: writable is what
 * the dashboard may change, reloadable is what re-reading is allowed to pick up. They are NOT the
 * same list, and the difference is the interesting part — DFIR_TELEGRAM_BOT_TOKEN is reloadable
 * (an operator editing .env by hand can rotate it without a restart) but NOT writable (the
 * dashboard has no business rewriting the war-room bot's credential).
 *
 * Membership is exact-match on the string the route sends, so an entry without a trailing
 * underscore names one key rather than a family.
 */
export const RELOADABLE_ENV_PREFIXES = new Set([
  "DFIR_VISION_",
  "DFIR_AI_",
  "DFIR_IRIS_",
  "DFIR_VELOCIRAPTOR_",
  "DFIR_TIMESKETCH_",
  "DFIR_NOTION_",
  "DFIR_CLICKUP_",
  "DFIR_VT_",
  "DFIR_ABUSEIPDB_",
  "DFIR_HUNTINGCH_",
  "DFIR_MB_",
  "DFIR_CROWDSTRIKE_",
  "DFIR_SHODAN_",
  "DFIR_MISP_",
  "DFIR_YETI_",
  "DFIR_OPENCTI_",
  "DFIR_ROCKYRACCOON_",
  "DFIR_GEOIP_",
  "DFIR_NETAPI_",
  "DFIR_VPNDETECTION_",
  "DFIR_LEAKCHECK_",
  "DFIR_HIBP_",
  "DFIR_DEHASHED_",
  "DFIR_PUSH_TOKEN",
  "DFIR_NSRL_",
  // Settings → KEV: whether the feed URL may point inside the operator's own network (#760).
  // Reloadable as well as writable — the route reads it per request, so a save that never reaches
  // process.env would leave the analyst staring at a setting that is on and does nothing.
  "DFIR_KEV_",
  "DFIR_TOOL_",
  // The exact key, not the DFIR_TELEGRAM_ family: a Telegram notification channel may borrow this
  // token, and both the channel route and the notifier read it live, so a rotation in .env has to be
  // reachable without a restart. Its siblings stay off deliberately — ACTION_USERS and SECRET_TOKEN
  // authorize the INBOUND bot, and nothing in the outbound path re-reads them.
  "DFIR_TELEGRAM_BOT_TOKEN",
  // Exact key. buildTlsFetch reads it from process.env at client-build time, so a save must land it
  // there before the integration's Test/reconnect rebuilds the client — without this reload the flag
  // sits in .env until a restart while the reconnect keeps refusing the insecure external host.
  "DFIR_TLS_ALLOW_INSECURE_EXTERNAL",
  // Exact key. parseSqliteRowStateCsv reads it from process.env on every import call, with nothing
  // captured at startup, so the reload is the whole change — without it the dashboard tells the
  // analyst to restart for a label list the next import would have picked up anyway (#1317).
  "DFIR_SQLITE_HIGH_VALUE_LABELS",
  // Missed evidence review (#1540). resolveJevSettings() reads process.env on every status
  // probe and every run, so a saved key decides behaviour as soon as it is reloaded.
  "DFIR_JEV_",
  // Import-time Sigma rules (#2202): the grader reads process.env on every import, so a saved
  // switch is live once reloaded. Same contract with the browser list and LIVE_FROM_ENV below.
  "DFIR_SIGMA_",
  // Watson (U2): the browser reloads DFIR_AI_WATSON_* as its own group so it can be reported live.
  "DFIR_AI_WATSON_",
  // Exact key: the synthesis route reads it from process.env on every run, so a save is live once
  // reloaded. Its DFIR_STATE_BACKUP_ siblings are captured at startup and stay off.
  "DFIR_STATE_BACKUP_BEFORE_SYNTH",
]);

/**
 * The THIRD list, and the one that answers a different question from the two around it.
 *
 * Writable is what the dashboard may change. Reloadable is what re-reading .env may pick up. This
 * is what re-reading is ENOUGH for: prefixes whose consumers read process.env at use time, with
 * nothing captured at startup, so loading the value IS the change taking effect and no restart is
 * owed.
 *
 * Being reloadable does not imply this (#760). DFIR_AI_ and DFIR_VISION_ reload happily and the
 * RUNNING analysis pipeline still holds its boot-time config — see composition/settingsReload.ts's
 * header for the per-prefix reasoning — so a save message built on "applied" alone told the analyst
 * an AI model change was live when it was not. POST /settings/reload reports this as `live` so the
 * dashboard can say what actually happened.
 *
 * THE DEFAULT IS "NOT LIVE". A prefix earns a place here only when its consumers demonstrably
 * re-read env on every use. DFIR_TOOL_ is a candidate by the same reasoning (its runner is
 * stateless) and is deliberately left out: promoting it changes the message for tool settings,
 * a separate behaviour change from the one #760 asked for, and over-reporting "restart" is the
 * safe direction to be wrong in.
 */
export const LIVE_FROM_ENV_PREFIXES = new Set([
  "DFIR_KEV_",
  // The SQLite importer's only reader is a per-call process.env read inside parseSqliteRowStateCsv
  // (#1317). Its tuning siblings DFIR_RANSOM_EXTS / DFIR_SAMPLE_HOSTS are module-scope sets built
  // once at import and stay off: calling them live would be #760 in the other direction.
  "DFIR_SQLITE_HIGH_VALUE_LABELS",
  // Missed evidence review (#1540). Both routes call resolveJevSettings() per request and it reads
  // process.env, with nothing captured at startup — so loading the env IS the change. Without this
  // the dashboard would tell an analyst to restart for a review the very next click would have run.
  "DFIR_JEV_",
  // Import-time Sigma rules (#2202): the grader reads process.env on every import.
  "DFIR_SIGMA_",
  // Watson (U2): buildWatsonProvider, the limits, the prompt file, the graph cap and the reaction
  // delay are all read from process.env per message. Exact match: DFIR_AI_ itself stays NOT live.
  "DFIR_AI_WATSON_",
  // Exact key: the synthesis route reads it from process.env on every run, so a save is live once
  // reloaded. Its DFIR_STATE_BACKUP_ siblings are captured at startup and stay off.
  "DFIR_STATE_BACKUP_BEFORE_SYNTH",
]);

// Only keys starting with one of these prefixes may be written via POST /settings/env. The
// dashboard can configure AI, integrations, enrichment, push, NSRL, and tools, but cannot
// rewrite core server config, security toggles, or filesystem paths.
const WRITABLE_ENV_PREFIXES = [
  "DFIR_VISION_",
  "DFIR_AI_",
  "DFIR_IRIS_",
  "DFIR_VELOCIRAPTOR_",
  "DFIR_TIMESKETCH_",
  "DFIR_NOTION_",
  "DFIR_CLICKUP_",
  "DFIR_VT_",
  "DFIR_ABUSEIPDB_",
  "DFIR_HUNTINGCH_",
  "DFIR_MB_",
  "DFIR_CROWDSTRIKE_",
  "DFIR_SHODAN_",
  "DFIR_MISP_",
  "DFIR_YETI_",
  "DFIR_OPENCTI_",
  "DFIR_ROCKYRACCOON_",
  "DFIR_GEOIP_",
  "DFIR_LEAKCHECK_",
  "DFIR_HIBP_",
  "DFIR_DEHASHED_",
  "DFIR_PUSH_TOKEN",
  "DFIR_NSRL_",
  "DFIR_KEV_",
  "DFIR_TOOL_",
  // The MCP model settings (DFIR_MCP_MODEL, _AGENT_MODEL, _AGENT_TIMEOUT_MS). The Companion holds
  // no MCP server URLs or bearer tokens (mcpBridge.ts), so no DFIR_MCP_<ID>_TOKEN key is read.
  "DFIR_MCP_",
  "DFIR_NOTIFY_",
  // TLS trust for a self-hosted audit-export collector (#929). The destinations themselves
  // live behind /audit-export, not in .env — only the CA path and the skip-verify flag are env.
  "DFIR_AUDIT_",
  // Cloud collection's network settings (#2310) — exact keys, so the vault key path
  // (DFIR_CLOUD_VAULT_KEY_FILE, denied above) can never ride in on a DFIR_CLOUD_ prefix.
  "DFIR_CLOUD_CA",
  "DFIR_CLOUD_INSECURE",
  "DFIR_CLOUD_PROXY_URL",
  // #2312: this companion's per-tenant share of Microsoft's daily audit query quota.
  "DFIR_CLOUD_M365_QUERY_BUDGET",
  "DFIR_SMTP_",
  "DFIR_HASHLOOKUP_",
  "DFIR_NETAPI_",
  "DFIR_VPNDETECTION_",
  "DFIR_RDAP_",
  "DFIR_OCR_",
  "DFIR_SYNTH_",
  "DFIR_DEEP_PASS_",
  "DFIR_ASK_",
  "DFIR_GAP_",
  // The Defender episode gap (defenderEpisodes.ts, #964) — a merge-time knob, not a secret.
  "DFIR_DEFENDER_",
  "DFIR_SSH_",
  "DFIR_TIMESTOMP_",
  "DFIR_ANOMALY_",
  "DFIR_ADVERSARY_",
  "DFIR_ATTACK_",
  "DFIR_HUNT_",
  "DFIR_PBHUNT_",
  "DFIR_MEMORY_",
  "DFIR_IMPORT_",
  "DFIR_UNDO_",
  "DFIR_CORRELATE_",
  "DFIR_SUPERTIMELINE_",
  // Password-spray detection tuning (#1086/#1104), including the within-upload thresholds
  // (DFIR_SPRAY_BURST_MINUTES/_SLOW_HOURS/_THRESHOLD/_SUCCESS_GRACE_MINUTES) and the cross-upload
  // observation-store retention (DFIR_SPRAY_OBSERVATION_RETENTION_HOURS) — none redirect case data
  // or relax a security control.
  "DFIR_SPRAY_",
  "DFIR_REPORT_",
  "DFIR_LOG_LEVEL",
  // Size cap of the always-on debug log (#1735). Read at startup; it bounds disk use, nothing more.
  "DFIR_DEBUG_LOG_MAX_MB",
  "DFIR_UPDATE_CHECK",
  "DFIR_STATE_BACKUP_",
  "DFIR_DEMO_RESET_HOURS",
  "DFIR_MAX_EVENTS",
  // The import memory guard's off switch (#1874), read per import.
  "DFIR_IMPORT_MEMORY_GUARD",
  "DFIR_MAX_BODY_MB",
  "DFIR_MAX_IMPORT_FILE_MB",
  "DFIR_MAX_UPLOAD_MB", // the dashboard's raw-body upload cap (#2336)
  "DFIR_FORENSIC_",
  "DFIR_ATTACKER_RAISE_CONFIRM", // ask before an attacker label changes this many events (#4029)
  // Import-time Sigma rules (#2202): the on/off switch, and #2204's status / level settings.
  "DFIR_SIGMA_",
  // The detection-rule pack's startup check (#2349): a notice switch, read once at startup.
  "DFIR_RULE_PACK_",
  "DFIR_DROP_",
  "DFIR_BEACON_",
  "DFIR_PHASE_",
  "DFIR_LEARNED_",
  "DFIR_SYNTH_ADVERSARY",
  "DFIR_AI_TIMEOUT_MS",
  "DFIR_AI_MAX_TOKENS",
  "DFIR_AI_CONTEXT_TOKENS",
  "DFIR_AI_SYNTH_MAX_EVENTS",
  "DFIR_AI_AUTO_SYNTHESIZE",
  "DFIR_AI_AUTO_SYNTHESIZE_MS",
  "DFIR_AI_SYNTH_THINKING_TOKENS",
  "DFIR_AI_DEBUG_USAGE",
  "DFIR_AI_VELO_",
  "DFIR_AI_SECOND_OPINION_",
  "DFIR_AI_CLAUDE_CODE_BIN",
  "DFIR_AI_CODEX_BIN",
  "DFIR_VISION_IMAGE_DETAIL",
  "DFIR_AI_",
  "DFIR_VISION_",
  // Missed evidence review (#1540) — the Jev role's own provider/model/key/limits. A separate
  // family from DFIR_AI_ because it is not one of the analysis roles: it grades super-timeline
  // rows for an analyst to read and writes no case state.
  "DFIR_JEV_",
  "DFIR_PRESIDIO_",
  // Tuning knobs the Settings modal has always rendered as editable fields but the original
  // allowlist (#240) never covered, so a save carrying them was rejected wholesale. All of them are
  // limits, delays, and display options — none redirects case data, relaxes a security control, or
  // changes where the server listens (those stay in DENIED_ENV_KEYS).
  "TAGGER_",
  "DFIR_ENRICH_",
  "DFIR_EXPOSURE_",
  "DFIR_GEOMAP_",
  "DFIR_MOBILE_",
  "DFIR_PRESENT_",
  "DFIR_VELO_HUNT_",
  "DFIR_VELO_MONITOR_",
  "DFIR_VELO_TEMP_ARTIFACT_", // #3334: the temporary-artifact cleanup — off switch and retention days
  "DFIR_LOOKALIKE_",
  "DFIR_D3FEND_",
  "DFIR_DEDUP",
  "DFIR_FLUSH_INTERVAL_MS",
  "DFIR_ATOMIC_WRITE_RETRIES",
  "DFIR_DISK_WARN_PCT",
  "DFIR_IMPORTERS_DIR",
  "DFIR_MAX_PINNED_FINDINGS",
  "DFIR_SQLITE_HIGH_VALUE_LABELS", // #1290 — an analyst-vouched substring list, display/analysis only
  "DFIR_LOG_MAX_TEMPLATES",
  "DFIR_PUBLIC_URL",
  "DFIR_UPDATE_REPO",
  "DFIR_DIAG_MAX_FILES",
  "DFIR_LOCAL_TELEMETRY",
  "DFIR_JOBS_MAX",
  "DFIR_JOBS_CONCURRENCY",
  "DFIR_JOBS_PER_CASE",
  // #1418: cap on Critical/High findings the post-synthesis task pass writes for — a cost knob.
  "DFIR_FINDING_TASKS_MAX",
  // The global opt-in that lets a DFIR_*_INSECURE=1 knob apply to a non-loopback host (the
  // per-integration _INSECURE keys are already writable through their family prefixes).
  "DFIR_TLS_ALLOW_INSECURE_EXTERNAL",
  // Ransomware/sample-host detection-tuning lists (#700) — rendered as Settings fields but, like
  // the #240 knobs above, never added to this allowlist, so a save silently dropped them.
  "DFIR_RANSOM_EXTS",
  "DFIR_RANSOM_EXTS_STRICT",
  "DFIR_SAMPLE_HOSTS",
  "DFIR_LAB_SETUP_PATHS", // #1946 — lab-setup folder fragments; only lowers a grade to Medium
];

/**
 * A dotenv record is one line — `KEY=value` — so a line break anywhere inside a record starts a
 * SECOND one, and `updateEnv` writes both halves verbatim. That turned the key allowlist below
 * into a formality (#422):
 *
 *   - through a VALUE: saving DFIR_AI_MODEL as `gpt-4o\nDFIR_HOST=0.0.0.0` presents exactly one
 *     key, an allowed one, and lands a DFIR_HOST assignment in .env;
 *   - through a KEY: `"DFIR_AI_X\nDFIR_HOST".startsWith("DFIR_AI_")` is true and the denylist is
 *     an exact-match Set, so a key carrying its own newline passes both checks too.
 *
 * Either way the caller writes a protected security, authentication, listener or filesystem
 * setting it is explicitly not allowed to name. So both halves are checked for SYNTAX before the
 * allowlist gets to decide anything:
 *
 *   - keys must be a plain POSIX environment name;
 *   - values must be strings containing no control characters at all. Real values here are API
 *     keys, URLs, numbers and booleans — none needs a control character, and rejecting the whole
 *     class beats reasoning about which of CR / LF / NUL each .env reader treats as a separator;
 *   - values must survive a round trip through every reader of the file (#2280): envCodec.ts
 *     quotes a value only when it needs it, and a value no shared quoting can hold is refused.
 */
const ENV_KEY_SYNTAX = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ENV_VALUE_CONTROL_CHAR = /\p{Cc}/u;

/** True when `value` is a string that can be written as one lossless dotenv record. */
function isStorableValue(value: unknown): value is string {
  return typeof value === "string" && !ENV_VALUE_CONTROL_CHAR.test(value) && encodeEnvValue(value) !== null;
}

/** A rejected key is echoed into a 400 body and the server log — never let it carry the payload. */
function safeKeyLabel(key: string): string {
  const flat = key.replace(/\p{Cc}/gu, "?");
  return flat.length > 64 ? `${flat.slice(0, 64)}…` : flat;
}

/** Validate that every key in `updates` is a well-formed name carrying a well-formed value, and is
 * on the writable allowlist rather than explicitly denied. `unset` names keys to remove (#1785) and
 * passes the same key rules; a key both written and removed — directly or as a DFIR_VISION_ key's
 * legacy alias — is rejected, because neither outcome is what the caller can be assumed to mean.
 * Returns an array of rejected keys, sanitized for display (empty = all ok). */
export function validateEnvUpdates(updates: Record<string, unknown>, unset: unknown = []): string[] {
  if (!Array.isArray(unset) || unset.some((key) => typeof key !== "string")) return ["unset"];
  const removed = new Set(unset.flatMap((key: string) => [key, legacyVisionAlias(key) ?? key]));
  const rejected =
    unset.length > 0 ? validateEnvUpdates(Object.fromEntries(unset.map((key) => [key, ""]))) : [];
  for (const key of Object.keys(updates)) if (removed.has(key)) rejected.push(safeKeyLabel(key));
  for (const [key, value] of Object.entries(updates)) {
    if (!ENV_KEY_SYNTAX.test(key) || !isStorableValue(value)) {
      rejected.push(safeKeyLabel(key));
      continue;
    }
    if (DENIED_ENV_KEYS.has(key)) {
      rejected.push(key);
      continue;
    }
    if (!WRITABLE_ENV_PREFIXES.some((p) => key.startsWith(p))) {
      rejected.push(key);
    }
  }
  return rejected;
}

/** The per-user, writable .env the installers seed (Windows: %LOCALAPPDATA%\DFIR-Companion\.env). */
export function perUserEnvFile(): string | null {
  const base = process.env.LOCALAPPDATA; // Windows only; undefined elsewhere
  return base ? join(base, "DFIR-Companion", ".env") : null;
}

/**
 * Resolve the SINGLE .env file the companion both READS at startup and WRITES via the dashboard.
 *
 * This MUST return the same path server startup loads (see the bootstrap at the bottom of
 * server.ts) — otherwise the dashboard "Save" writes a .env the server never reads. Historically
 * this module hard-coded `process.cwd()/.env`, so when the Chocolatey shim was launched from
 * C:\Windows\system32 the save landed in C:\Windows\system32\.env and silently did nothing.
 *
 * Priority:
 *  1. DFIR_ENV_FILE — explicit override (installers set it; AppImage/read-only mounts need it).
 *  2. SEA build (portable EXE / Chocolatey):
 *     a. the per-user writable file the installers seed (%LOCALAPPDATA%\DFIR-Companion\.env) if it
 *        exists — self-heals when the persistent DFIR_ENV_FILE env var hasn't yet propagated into
 *        the launching shell (a classic Chocolatey gotcha);
 *     b. otherwise the .env next to the EXE (a plain portable unzip).
 *  3. Dev / Docker — cwd/.env (unchanged behaviour).
 */
export function resolveEnvFilePath(): string {
  const explicit = process.env.DFIR_ENV_FILE?.trim();
  if (explicit) return resolve(explicit);
  if (isSeaRuntime()) {
    const perUser = perUserEnvFile();
    if (perUser && existsSync(perUser)) return perUser;
    return join(dirname(process.execPath), ".env");
  }
  return resolve(process.cwd(), ".env");
}

// Secrets whose name has no secret suffix: a proxy URL can carry user:password (#2310).
const SECRET_KEYS = new Set(["DFIR_CLOUD_PROXY_URL"]);

// Numeric settings whose name only contains a secret word (#3808). An exact list, so it can never
// unmask a real secret; the `_KEY_`/`_TOKEN_` infix rule still covers DFIR_AI_KEY_<PROVIDER>.
const NON_SECRET_KEYS = new Set(["DFIR_AI_WATSON_TOKEN_LIMIT", "DFIR_STORAGE_KEY_USE_WINDOW_HOURS"]);

export function isSecretKey(key: string): boolean {
  if (NON_SECRET_KEYS.has(key.toUpperCase())) return false;
  if (SECRET_KEYS.has(key.toUpperCase())) return true;
  return SECRET_SUFFIXES.some((s) => key.toUpperCase().endsWith(s) || key.toUpperCase().includes(s + "_"));
}

async function readRaw(): Promise<string> {
  try {
    return await readFile(resolveEnvFilePath(), "utf8");
  } catch (err) {
    // Only "no file yet" is empty: a save after a failed read would write back just the new keys.
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return "";
    throw err;
  }
}

// Every reader of the file goes through the startup loader's own parser (#2280), so a value
// reads the same on Test / reconnect as it will after a restart.
const parseLines = parseEnvText;

/** The .env file's values as saved, unmasked. Server-internal: never send the result to a browser. */
export async function readEnvFile(): Promise<Record<string, string>> {
  return parseLines(await readRaw());
}

/**
 * Re-read the .env file and apply every key starting with `prefix` into `process.env`, so a
 * runtime "reconnect" can pick up settings saved via POST /settings/env WITHOUT a full restart
 * (updateEnv only writes the file). Scoped to one prefix (e.g. "DFIR_IRIS_") to avoid disturbing
 * unrelated live config. Returns the keys applied.
 */
export async function reloadEnvPrefix(prefix: string): Promise<string[]> {
  const raw = parseLines(await readRaw());
  const applied: string[] = [];
  for (const [k, v] of Object.entries(raw)) {
    if (k.startsWith(prefix)) {
      process.env[k] = v;
      applied.push(k);
    }
  }
  // Keys a save removed from .env (#1785). Only lines that were really in the file are deleted
  // from process.env — a variable that came from the shell and never from .env is not this
  // reload's to drop — and each removal is consumed here, so a later reload leaves a value
  // supplied afterwards alone. A vision key's legacy alias goes with the key it stood in for.
  for (const [key, names] of [...pendingEnvRemovals]) {
    if (!key.startsWith(prefix)) continue;
    pendingEnvRemovals.delete(key);
    names.filter((name) => !Object.hasOwn(raw, name)).forEach((name) => delete process.env[name]);
    applied.push(key);
  }
  return applied;
}

/** What GET /settings/env shows in place of a set secret. Written back, it means "unchanged" (#3891). */
export const ENV_SECRET_SENTINEL = "••••••••";

/** Return all .env values; secrets are replaced with the sentinel string. */
export async function getEnvForSettings(): Promise<Record<string, string>> {
  // Surface legacy DFIR_AI_* vision values under the renamed DFIR_VISION_* keys so an existing
  // install's values still populate the renamed Settings fields (a Save then writes the new names).
  const raw = withVisionEnvAliases(parseLines(await readRaw())) as Record<string, string>;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    out[k] = isSecretKey(k) && v ? ENV_SECRET_SENTINEL : v;
  }
  return out;
}

/**
 * Update specific keys in the .env file, preserving comments and structure.
 * Keys not already in the file are appended, unless the value is empty: an empty value for a key
 * already in the file IS written, as `KEY=`. To remove a key, pass it in `unset` — the Settings
 * modal does that for a cleared field (#2465).
 * `unset` keys lose their line (and a DFIR_VISION_ key its legacy DFIR_AI_ alias, which would
 * otherwise stand in for it again), and are queued for reloadEnvPrefix to drop from process.env.
 */
// One writer at a time. updateEnv is a read-modify-write over a single file, so two overlapping
// saves — the setup wizard and the Settings modal, or two browser tabs — both read the same
// baseline and the second atomicWrite replaces the first caller's keys wholesale. atomicWrite makes
// each individual write atomic; it cannot make the read and the write one step. The 200 has already
// gone out by then, so the loss is silent (#510).
//
// Scope is this process, which is the whole exposure: the companion is the only writer of its own
// .env, and every save arrives through one server. Two companions pointed at one file would still
// race, and closing that would take an on-disk lock — not worth the failure modes (a stale lock
// blocks every save) for a configuration nothing else is supposed to be writing.
let envWriteQueue: Promise<unknown> = Promise.resolve();

/**
 * Removals a save made in .env and a reload has not yet applied to process.env (#1785): the key
 * the caller unset → the names whose lines were actually removed (the key and/or its legacy alias).
 */
const pendingEnvRemovals = new Map<string, readonly string[]>();

function withEnvWriteLock<T>(run: () => Promise<T>): Promise<T> {
  // Run whether or not the previous save succeeded: one failed write must not wedge every later one.
  const result = envWriteQueue.then(run, run);
  envWriteQueue = result.then(
    () => undefined,
    () => undefined,
  );
  return result;
}

export async function updateEnv(
  requested: Record<string, string>,
  unset: readonly string[] = [],
): Promise<void> {
  // A secret posted back as GET's masked placeholder is the caller echoing what it was shown, not a
  // new value: keep the stored secret, as the server-set editor does with its own placeholder (#3891).
  const updates = Object.fromEntries(
    Object.entries(requested).filter(([key, value]) => !(isSecretKey(key) && value === ENV_SECRET_SENTINEL)),
  );
  // Fail closed on the record syntax even though the route validates first (#422). This function
  // is exported, and the cost of a caller forgetting is an attacker-authored line in the file the
  // server reads its security configuration from. The allowlist stays the route's business — this
  // only refuses to write something that would not be a single well-formed dotenv record.
  for (const [key, value] of Object.entries(updates)) {
    if (!ENV_KEY_SYNTAX.test(key) || !isStorableValue(value)) {
      throw new Error(`refusing to write malformed .env record for key "${safeKeyLabel(key)}"`);
    }
  }
  if (unset.some((key) => !ENV_KEY_SYNTAX.test(key)))
    throw new Error("refusing to remove a malformed .env key");
  const targets = new Map(unset.map((key) => [key, [key, legacyVisionAlias(key) ?? key]]));
  // Read and write as one step, or a concurrent save that read the same baseline overwrites us.
  return withEnvWriteLock(async () => {
    const raw = await readRaw();
    const inFile = parseLines(raw);
    const removed = new Set([...targets.values()].flat());
    // Owner-only: .env holds the provider API keys, and atomicWrite replaces the file, so an
    // operator's own `chmod 600` would otherwise be undone by every save (#3856).
    await atomicWrite(resolveEnvFilePath(), applyEnvUpdates(raw, updates, removed), ENV_FILE_MODE);
    // Only after the write landed: a failed save removed nothing, so nothing is queued. Only names
    // that had a line are queued, so a shell-only legacy alias survives the reload.
    for (const [key, names] of targets) {
      const gone = [...new Set(names)].filter((name) => Object.hasOwn(inFile, name));
      if (gone.length > 0) pendingEnvRemovals.set(key, gone);
    }
    for (const key of Object.keys(updates)) {
      pendingEnvRemovals.delete(key);
      pendingEnvRemovals.forEach((names, owner) =>
        pendingEnvRemovals.set(
          owner,
          names.filter((name) => name !== key),
        ),
      );
    }
  });
}

/** The file text with `updates` applied in place; keys not already in the file are appended. */
function applyEnvUpdates(
  raw: string,
  updates: Record<string, string>,
  removed: ReadonlySet<string> = new Set(),
): string {
  const lines = raw.split("\n");
  const updatedKeys = new Set<string>();

  const keyOf = (line: string): string | undefined => {
    const trimmed = line.trim();
    const eq = trimmed.startsWith("#") ? -1 : trimmed.indexOf("=");
    return eq < 0 ? undefined : trimmed.slice(0, eq).trim();
  };
  const newLines = lines
    .filter((line) => !removed.has(keyOf(line) ?? ""))
    .map((line) => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) return line;
      const eq = trimmed.indexOf("=");
      if (eq < 0) return line;
      const key = trimmed.slice(0, eq).trim();
      if (key in updates) {
        updatedKeys.add(key);
        return `${key}=${encodeEnvValue(updates[key]) ?? ""}`;
      }
      return line;
    });

  const appended = Object.entries(updates)
    .filter(([key, val]) => !updatedKeys.has(key) && val !== "")
    .map(([key, val]) => `${key}=${encodeEnvValue(val) ?? ""}`);

  // End on exactly one line break. Without it, a line appended to the file later (a script,
  // `echo KEY=value >> .env`) joins the last saved setting and breaks both keys.
  const body = [...trimTrailingBlankLines(newLines), ...appended].join("\n");
  return body === "" ? "" : `${body}\n`;
}

function trimTrailingBlankLines(lines: readonly string[]): readonly string[] {
  let end = lines.length;
  while (end > 0 && lines[end - 1].trim() === "") end--;
  return lines.slice(0, end);
}

/**
 * Read the file, decide the updates from what it holds, and write them — all under the write lock,
 * so a Settings save cannot land between the read and the write and be lost (#510). For writes
 * that depend on current values, such as the AI key move. Returns what `compute` returned.
 */
export async function updateEnvFrom<T>(
  compute: (env: Record<string, string>) => { updates: Record<string, string>; result: T },
): Promise<T> {
  return withEnvWriteLock(async () => {
    const raw = await readRaw();
    const { updates, result } = compute(parseLines(raw));
    for (const [key, value] of Object.entries(updates)) {
      if (!ENV_KEY_SYNTAX.test(key) || !isStorableValue(value)) {
        throw new Error(`refusing to write malformed .env record for key "${safeKeyLabel(key)}"`);
      }
    }
    if (Object.keys(updates).length > 0)
      await atomicWrite(resolveEnvFilePath(), applyEnvUpdates(raw, updates), ENV_FILE_MODE);
    return result;
  });
}
