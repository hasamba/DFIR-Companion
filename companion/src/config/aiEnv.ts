// The screenshot/vision provider config was renamed DFIR_AI_* → DFIR_VISION_* (2026-07). This model
// reads SCREENSHOTS ONLY (it must be multimodal); the DFIR_AI_SYNTH_* family does ALL text work
// (CSV/log extraction, synthesis, ask/explain, summaries, hunts, …).
//
// The legacy DFIR_AI_* names are still honored as a DEPRECATED fallback so existing .env files keep
// working after an upgrade — the new DFIR_VISION_* name WINS when both are set. Only the five vision
// vars below moved; the shared tuning vars (DFIR_AI_TIMEOUT_MS / _MAX_TOKENS / _CONTEXT_TOKENS) and
// the whole DFIR_AI_SYNTH_* family are intentionally NOT renamed.

import { isOperatorNetworkHost } from "../providers/urlValidation.js";

export type VisionEnvSuffix = "PROVIDER" | "MODEL" | "KEY" | "BASE_URL" | "IMAGE_DETAIL";

/** A subset of process.env — any string-keyed env-like map. */
export type EnvSource = Record<string, string | undefined>;

/** The five vision-config suffixes, in .env declaration order. */
export const VISION_ENV_SUFFIXES: readonly VisionEnvSuffix[] = [
  "PROVIDER",
  "MODEL",
  "KEY",
  "BASE_URL",
  "IMAGE_DETAIL",
];

/** A blank value counts as unset: `KEY=` loads as "", and "" must not pass a `??` fallback (#1785). */
const setValue = (value: string | undefined): string | undefined => (value?.trim() ? value : undefined);

/** New DFIR_VISION_<suffix> wins; legacy DFIR_AI_<suffix> is the deprecated fallback. Blank is unset. */
export function visionEnv(env: EnvSource, suffix: VisionEnvSuffix): string | undefined {
  return setValue(env[`DFIR_VISION_${suffix}`]) ?? setValue(env[`DFIR_AI_${suffix}`]);
}

/** The legacy DFIR_AI_<suffix> name behind a DFIR_VISION_<suffix> key, or undefined for any other key. */
export function legacyVisionAlias(key: string): string | undefined {
  const suffix = key.startsWith("DFIR_VISION_") ? key.slice("DFIR_VISION_".length) : "";
  return (VISION_ENV_SUFFIXES as readonly string[]).includes(suffix) ? `DFIR_AI_${suffix}` : undefined;
}

/**
 * For the Settings form: surface each legacy DFIR_AI_<suffix> value under its new DFIR_VISION_<suffix>
 * key when the new key is unset or blank in the file, so an existing install's value still populates the
 * renamed field (and a Save then writes the canonical new name). Returns a shallow copy — never
 * mutates the input. The legacy keys are left in place so nothing is hidden.
 */
export function withVisionEnvAliases(env: EnvSource): EnvSource {
  const out: EnvSource = { ...env };
  for (const suffix of VISION_ENV_SUFFIXES) {
    const newKey = `DFIR_VISION_${suffix}`;
    const oldKey = `DFIR_AI_${suffix}`;
    if (setValue(out[newKey]) === undefined && out[oldKey] !== undefined) out[newKey] = out[oldKey];
  }
  return out;
}

// One saved key and base URL per API provider (DFIR_AI_KEY_<PROVIDER>, DFIR_AI_BASE_URL_<PROVIDER>),
// so switching a role to another provider needs nothing typed again. The per-role *_KEY and
// *_BASE_URL slots are provider-agnostic: a role moved from openrouter to gemini kept sending the
// OpenRouter key, and Google answered HTTP 400. The CLI providers (claude-code, codex) sign in on
// their own and have no entry.
export const PROVIDER_ENV_NAMES: Readonly<Record<string, string>> = {
  openai: "OPENAI",
  openrouter: "OPENROUTER",
  ollama: "OLLAMA",
  litellm: "LITELLM",
  gemini: "GEMINI",
  anthropic: "ANTHROPIC",
  azure: "AZURE",
  // #3112: the key slot holds an optional Bedrock API key (bearer); blank = the AWS credential chain.
  // The base URL slot is an optional endpoint override (e.g. a VPC interface endpoint).
  bedrock: "BEDROCK",
};

// Providers whose blank base URL means "the provider's own endpoint" and must never borrow the vision
// role's address: a Bedrock request is signed with AWS credentials (or carries a Bedrock API key), so
// a LAN proxy URL set for another provider must not receive it (#3112).
// Vertex (#3155) has no base URL at all: its Google token only goes to the region's Google host.
const NO_BORROWED_BASE_URL: ReadonlySet<string> = new Set(["bedrock", "vertex"]);

export type ProviderEnvSetting = "KEY" | "BASE_URL";

/** API providers with no built-in base URL: the analyst's own resource address is the only one. */
const NO_DEFAULT_BASE_URL: ReadonlySet<string> = new Set(["azure"]);

/** The saved setting for one provider, or undefined when none is set. A blank value counts as unset. */
export function providerEnv(
  env: EnvSource,
  provider: string | undefined,
  setting: ProviderEnvSetting,
): string | undefined {
  const name = PROVIDER_ENV_NAMES[(provider ?? "").trim().toLowerCase()];
  const value = name ? env[`DFIR_AI_${setting}_${name}`]?.trim() : undefined;
  return value || undefined;
}

/** The same API provider, compared case- and space-insensitively. Unknown never matches. */
function sameProvider(a: string | undefined, b: string | undefined): boolean {
  const left = (a ?? "").trim().toLowerCase();
  return left !== "" && left === (b ?? "").trim().toLowerCase();
}

/** A base URL that stays on this machine or the operator's own network (loopback, RFC1918, …). */
function staysOnOperatorNetwork(url: string): boolean {
  try {
    return isOperatorNetworkHost(new URL(url).hostname);
  } catch {
    return false;
  }
}

/**
 * The key or base URL one AI role uses: its own value, then the saved value for the provider it
 * uses, then the vision value. A blank value is unset at every step, the same as a missing one,
 * because Settings saves an untouched field as an empty value (#3123).
 *
 * The vision value is the vision role's own value (a provider's saved value is never lent to
 * another provider), and it belongs to the vision provider. A role on the same, named provider
 * borrows it. A role on another provider never borrows the vision KEY (a key is only valid for its provider,
 * #1720), and borrows the vision BASE_URL only when that address stays on the operator's machine or
 * network — so a blank field neither moves a local role to a hosted default nor sends its prompt
 * and its own key to another provider's hosted endpoint.
 */
export function resolveRoleSetting(
  env: EnvSource,
  provider: string | undefined,
  setting: ProviderEnvSetting,
  roleValue: string | undefined,
): string | undefined {
  const own = setValue(roleValue);
  if (own !== undefined) return own;
  const slot = providerEnv(env, provider, setting);
  if (slot !== undefined) return slot;
  const vision = roleOwnSetting(env, "vision", setting);
  if (vision === undefined || sameProvider(visionEnv(env, "PROVIDER"), provider)) return vision;
  // #3111: a provider with no default address (azure) has no hosted default to protect against, so it
  // never borrows another provider's local address — its key would go to that server.
  if (NO_DEFAULT_BASE_URL.has((provider ?? "").trim().toLowerCase())) return undefined;
  if (NO_BORROWED_BASE_URL.has((provider ?? "").trim().toLowerCase())) return undefined;
  return setting === "BASE_URL" && staysOnOperatorNetwork(vision) ? vision : undefined;
}

// Where each of the AI roles reads its provider and its own key / base URL. aiProviders.ts
// builds the running roles from this table, the model picker reads saved credentials through it,
// and the per-provider key migration checks every role against it — one reader, so the three
// cannot drift apart.
export type AiRoleId =
  | "vision"
  | "synthesis"
  | "synthesis-fallback"
  | "velociraptor"
  | "light"
  | "second-opinion"
  | "reconcile"
  | "watson";

/** The Velociraptor role's provider when DFIR_AI_VELO_PROVIDER is unset or blank. */
export const DEFAULT_VELO_PROVIDER = "openrouter";
/** The Velociraptor role's model when DFIR_AI_VELO_MODEL is unset — a VALID OpenRouter id (claude-haiku-latest 400s there). */
export const DEFAULT_VELO_MODEL = "anthropic/claude-haiku-4.5";

export interface AiRoleSource {
  readonly role: AiRoleId;
  /** The provider the role runs on. */
  readonly provider: (env: EnvSource) => string | undefined;
  /** The env names that hold the role's own value, winner first (vision: new name, then legacy). */
  readonly ownNames: (setting: ProviderEnvSetting) => readonly string[];
}

export const AI_ROLE_SOURCES: Readonly<Record<AiRoleId, AiRoleSource>> = {
  vision: {
    role: "vision",
    provider: (env) => visionEnv(env, "PROVIDER"),
    ownNames: (s) => [`DFIR_VISION_${s}`, `DFIR_AI_${s}`],
  },
  synthesis: {
    role: "synthesis",
    provider: (env) => env.DFIR_AI_SYNTH_PROVIDER?.trim() || visionEnv(env, "PROVIDER"),
    ownNames: (s) => [`DFIR_AI_SYNTH_${s}`],
  },
  // #1734: the model synthesis switches to when a safety filter stops it. A blank provider runs on
  // the synthesis provider, the same fallback the running role uses (synthesisFallbackConfig).
  "synthesis-fallback": {
    role: "synthesis-fallback",
    provider: (env) => env.DFIR_AI_SYNTH_FALLBACK_PROVIDER?.trim() || AI_ROLE_SOURCES.synthesis.provider(env),
    ownNames: (s) => [`DFIR_AI_SYNTH_FALLBACK_${s}`],
  },
  velociraptor: {
    role: "velociraptor",
    provider: (env) => env.DFIR_AI_VELO_PROVIDER?.trim() || DEFAULT_VELO_PROVIDER,
    ownNames: (s) => [`DFIR_AI_VELO_${s}`],
  },
  // #2593: the light-task model for small, well-scoped calls (language hunts, query translation).
  // Off until DFIR_AI_LIGHT_MODEL is set; provider/key/base URL fall back like second-opinion.
  light: {
    role: "light",
    provider: (env) => env.DFIR_AI_LIGHT_PROVIDER?.trim() || visionEnv(env, "PROVIDER"),
    ownNames: (s) => [`DFIR_AI_LIGHT_${s}`],
  },
  "second-opinion": {
    role: "second-opinion",
    provider: (env) => env.DFIR_AI_SECOND_OPINION_PROVIDER?.trim() || visionEnv(env, "PROVIDER"),
    ownNames: (s) => [`DFIR_AI_SECOND_OPINION_${s}`],
  },
  reconcile: {
    role: "reconcile",
    provider: (env) => env.DFIR_AI_RECONCILE_PROVIDER?.trim() || visionEnv(env, "PROVIDER"),
    ownNames: (s) => [`DFIR_AI_RECONCILE_${s}`],
  },
  // U2: Watson, the per-case chat. A blank provider runs on the synthesis provider and sends what
  // synthesis sends, like synthesis-fallback; a named provider resolves its own like any role.
  watson: {
    role: "watson",
    provider: (env) =>
      env.DFIR_AI_WATSON_PROVIDER?.trim().toLowerCase() || AI_ROLE_SOURCES.synthesis.provider(env),
    ownNames: (s) => [`DFIR_AI_WATSON_${s}`],
  },
};

/**
 * U2: Watson is off when it runs on a provider other than synthesis's and has no model of its own —
 * it never guesses a model on another provider. A blank Watson provider always runs on synthesis's.
 */
export function watsonRoleOff(env: EnvSource): boolean {
  const own = env.DFIR_AI_WATSON_PROVIDER?.trim().toLowerCase();
  if (!own || env.DFIR_AI_WATSON_MODEL?.trim()) return false;
  return own !== AI_ROLE_SOURCES.synthesis.provider(env)?.trim().toLowerCase();
}

/** The roles that inherit the synthesis role's key and base URL while their own provider is blank. */
const SYNTHESIS_INHERITORS: Readonly<Partial<Record<AiRoleId, string>>> = {
  "synthesis-fallback": "DFIR_AI_SYNTH_FALLBACK_PROVIDER",
  watson: "DFIR_AI_WATSON_PROVIDER",
};

/**
 * The role's own value: the first of its names that is set and not blank, like visionEnv (#3123).
 * Vision's legacy name counts only while it still belongs to the vision provider.
 */
export function roleOwnSetting(
  env: EnvSource,
  role: AiRoleId,
  setting: ProviderEnvSetting,
): string | undefined {
  for (const name of AI_ROLE_SOURCES[role].ownNames(setting)) {
    if (legacyVisionAlias(`DFIR_VISION_${setting}`) === name && !legacyVisionValuesApply(env)) continue;
    const value = setValue(env[name]);
    if (value !== undefined) return value;
  }
  return undefined;
}

/**
 * A legacy DFIR_AI_KEY / DFIR_AI_BASE_URL belongs to the legacy DFIR_AI_PROVIDER. Once the vision
 * provider is renamed to another provider, those values are stale and must not be sent to it.
 */
function legacyVisionValuesApply(env: EnvSource): boolean {
  const legacyProvider = setValue(env.DFIR_AI_PROVIDER);
  return legacyProvider === undefined || sameProvider(legacyProvider, visionEnv(env, "PROVIDER"));
}

/** The key or base URL a role actually sends, on the provider it actually runs on. */
export function resolveAiRoleSetting(
  env: EnvSource,
  role: AiRoleId,
  setting: ProviderEnvSetting,
): string | undefined {
  const own = roleOwnSetting(env, role, setting);
  // #1734 / U2: a fallback or Watson on the synthesis provider (its own provider blank) sends what
  // synthesis sends, so a blank own key never swaps the synthesis key for another value.
  const providerName = SYNTHESIS_INHERITORS[role];
  if (providerName && !own?.trim() && !env[providerName]?.trim())
    return resolveAiRoleSetting(env, "synthesis", setting);
  return resolveRoleSetting(env, AI_ROLE_SOURCES[role].provider(env), setting, own);
}

/** The synthesis settings a CLI command (synthesize, deep-pass) can override with a flag. */
export interface CliSynthesisFlags {
  readonly provider?: string;
  readonly model?: string;
  readonly key?: string;
  readonly baseUrl?: string;
}

/**
 * The env a CLI command builds its synthesis provider from: each flag given stands in for the
 * synthesis role's own value. The command then resolves through the same chain the server uses, so
 * provider slots and the blank-is-unset rule apply to it too (#3123). Returns a copy.
 */
export function cliSynthesisEnv(env: EnvSource, flags: CliSynthesisFlags): EnvSource {
  const overrides: EnvSource = {
    DFIR_AI_SYNTH_PROVIDER: flags.provider,
    DFIR_AI_SYNTH_MODEL: flags.model,
    DFIR_AI_SYNTH_KEY: flags.key,
    DFIR_AI_SYNTH_BASE_URL: flags.baseUrl,
  };
  const given = Object.entries(overrides).filter(([, value]) => value !== undefined);
  return { ...env, ...Object.fromEntries(given) };
}
