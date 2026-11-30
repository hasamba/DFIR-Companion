import {
  AI_ROLE_SOURCES,
  DEFAULT_VELO_MODEL,
  resolveAiRoleSetting,
  visionEnv,
  watsonRoleOff,
  type AiRoleId,
  type EnvSource,
} from "../config/aiEnv.js";
import { isLoopbackHost } from "../providers/urlValidation.js";
import {
  liteLlmLocality,
  NO_LITELLM_LOCALITY,
  normalizeProxyUrl,
  type LiteLlmLocality,
} from "./liteLlmLocality.js";

export { liteLlmLocality, type LiteLlmLocality } from "./liteLlmLocality.js";

// Providers that send their requests to the configured base URL. The CLI providers (claude-code,
// codex) ignore it and talk to their own cloud service, so a stale loopback URL never makes them local.
const URL_PROVIDERS: ReadonlySet<string> = new Set([
  "openai",
  "openrouter",
  "ollama",
  "litellm",
  "gemini",
  "anthropic",
]);

/** The base URL's hostname when it is a well-formed http(s) URL, else undefined. */
function httpHostname(baseUrl: string): string | undefined {
  try {
    const url = new URL(baseUrl);
    if (url.protocol !== "http:" && url.protocol !== "https:") return undefined;
    return url.hostname.replace(/^\[|\]$/g, "");
  } catch {
    return undefined;
  }
}

// Ollama names its cloud models with a tag ending in "cloud" ("gpt-oss:120b-cloud", "glm-4.6:cloud").
// A local Ollama daemon forwards those to Ollama Cloud, so a loopback URL alone does not keep them on-box.
const CLOUD_MODEL_TAG = /:(?:[^:/]*-)?cloud$/i;

/**
 * Is the configured AI provider on-box (so screenshots sent to it don't leave the machine)?
 * Used to decide whether screenshots get OCR redaction and whether to warn that they are NOT
 * anonymized. Decided from the address the provider actually sends to: a missing base URL is
 * external for every provider (#3106 — ollama then targets hosted Ollama Cloud). A cloud-tagged
 * model is external even behind a loopback URL. A LiteLLM proxy is a gateway, so its loopback
 * address says nothing about where the model runs (#3124): a LiteLLM provider, or any provider whose
 * base URL is a LiteLLM proxy URL, is local only for a model the analyst listed (`liteLlmLocality`).
 * Left out, nothing is listed — fail closed.
 */
export function isLocalAiProvider(
  name: string | undefined,
  baseUrl: string | undefined,
  model?: string,
  litellm: LiteLlmLocality = NO_LITELLM_LOCALITY,
): boolean {
  const provider = (name ?? "").trim().toLowerCase();
  if (!URL_PROVIDERS.has(provider)) return false;
  const trimmedModel = (model ?? "").trim();
  if (CLOUD_MODEL_TAG.test(trimmedModel)) return false;
  const trimmed = (baseUrl ?? "").trim();
  if (!trimmed) return false;
  const host = httpHostname(trimmed);
  if (host === undefined || !isLoopbackHost(host)) return false;
  const viaLiteLlm = provider === "litellm" || litellm.proxyUrls.has(normalizeProxyUrl(trimmed) ?? "");
  return !viaLiteLlm || litellm.models.has(trimmedModel);
}

/** Is the screenshot (vision) model on-box, judged by the base URL its provider is built with? */
export function visionAiIsLocal(env: EnvSource): boolean {
  return isLocalAiProvider(
    visionEnv(env, "PROVIDER"),
    resolveAiRoleSetting(env, "vision", "BASE_URL"),
    visionEnv(env, "MODEL"),
    liteLlmLocality(env),
  );
}

// ── Where each AI role sends case data (#3115) ─────────────────────────────────────────────
// Diagnostics says "local" only when every role that can send case data is on-box. Each role's
// provider, base URL and model come from the same aiEnv helpers its builder uses
// (composition/aiProviders.ts, composition/watsonProvider.ts); the activity rules below mirror the
// builders' own gates, and tests/analysis/aiRoleLocality.parity.test.ts checks them against the builders.

/** One AI role that can send case data: where it sends it. Never carries a key. */
export interface AiRoleDestination {
  // #3122: "mcp" (MCP investigations, run through the Claude Code CLI) and "presidio" (the analyzer that
  // receives masked prompt text) are not model roles, but they send case data too.
  readonly role: AiRoleId | "jev" | "mcp" | "presidio";
  readonly provider: string;
  readonly baseUrl: string | undefined;
  readonly model: string | undefined;
}

const set = (v: string | undefined): string | undefined => v?.trim() || undefined;
const RECONCILE_ALIASES = new Set(["same-as-a", "same-as-b"]);

function destination(env: EnvSource, role: AiRoleId, model: string | undefined): AiRoleDestination[] {
  const provider = set(AI_ROLE_SOURCES[role].provider(env));
  if (!provider) return [];
  return [{ role, provider, baseUrl: resolveAiRoleSetting(env, role, "BASE_URL"), model }];
}

/** synthesisFallbackConfig's gate: a model of its own, and not the synthesis provider + model again. */
function fallbackActive(env: EnvSource, synthModel: string | undefined): boolean {
  const model = set(env.DFIR_AI_SYNTH_FALLBACK_MODEL);
  if (!model) return false;
  const synthProvider = set(AI_ROLE_SOURCES.synthesis.provider(env))?.toLowerCase();
  const provider = set(AI_ROLE_SOURCES["synthesis-fallback"].provider(env))?.toLowerCase();
  return !(provider === synthProvider && model === synthModel?.trim());
}

/**
 * A custom referee (#1466) can send case data even with the second opinion off: a saved referee failure
 * can still be retried. same-as-a/b run on model A or B, which are counted on their own.
 */
function customReferee(env: EnvSource): string | undefined {
  const model = set(env.DFIR_AI_RECONCILE_MODEL);
  return model && !RECONCILE_ALIASES.has(model.toLowerCase()) ? model : undefined;
}

/** Every AI role that is configured and can send case data, with the address it sends to. */
export function activeAiRoleDestinations(env: EnvSource): AiRoleDestination[] {
  const synthModel = set(env.DFIR_AI_SYNTH_MODEL) ?? set(visionEnv(env, "MODEL"));
  const synthesis = destination(env, "synthesis", synthModel);
  const watsonModel = set(env.DFIR_AI_WATSON_MODEL) ?? synthModel;
  return [
    ...destination(env, "vision", set(visionEnv(env, "MODEL"))),
    ...synthesis,
    ...(fallbackActive(env, synthModel)
      ? destination(env, "synthesis-fallback", set(env.DFIR_AI_SYNTH_FALLBACK_MODEL))
      : []),
    ...(watsonRoleOff(env) ? [] : destination(env, "watson", watsonModel)),
    ...(set(env.DFIR_AI_SECOND_OPINION_MODEL)
      ? destination(env, "second-opinion", set(env.DFIR_AI_SECOND_OPINION_MODEL))
      : []),
    ...(customReferee(env) ? destination(env, "reconcile", customReferee(env)) : []),
    ...(set(env.DFIR_AI_LIGHT_MODEL) ? destination(env, "light", set(env.DFIR_AI_LIGHT_MODEL)) : []),
    // The VQL hunt model always builds (default openrouter) and VQL hunts need no Velociraptor
    // server, so it can send case data whenever text AI is set up at all.
    ...(synthesis.length
      ? destination(env, "velociraptor", set(env.DFIR_AI_VELO_MODEL) ?? DEFAULT_VELO_MODEL)
      : []),
  ];
}

/** The analyst's name for each role in the Diagnostics view, its text and the support bundle. */
export const AI_ROLE_LABELS: Readonly<Record<AiRoleDestination["role"], string>> = {
  vision: "screenshots",
  synthesis: "synthesis",
  "synthesis-fallback": "synthesis fallback",
  watson: "Watson",
  "second-opinion": "second opinion",
  reconcile: "referee",
  light: "light-task model",
  velociraptor: "VQL hunts",
  jev: "Jev decision model",
  mcp: "MCP investigations",
  presidio: "Presidio",
};

/**
 * Is a Presidio analyzer URL on this machine? Only a loopback host is (#3122: "non-loopback counts").
 * The Compose service name `presidio-analyzer` is NOT exempt: on a native install that name can resolve
 * to a shared LAN analyzer, and nothing here can tell the two apart. A malformed or non-http(s) URL is
 * not local either (conservative).
 */
function presidioIsLocal(url: string | undefined): boolean {
  const host = httpHostname((url ?? "").trim());
  return host !== undefined && isLoopbackHost(host);
}

/**
 * #3122: a Presidio analyzer off this machine receives masked prompt text, so it counts like a role.
 * Only an analyzer that is NOT local is returned: a loopback analyzer adds nothing to the verdict, and
 * counting it would let a Presidio-only setup read as "stays on this machine".
 */
export function presidioDestination(env: EnvSource): AiRoleDestination[] {
  const url = set(env.DFIR_PRESIDIO_URL);
  if (!url || presidioIsLocal(url)) return [];
  return [{ role: "presidio", provider: "presidio", baseUrl: url, model: undefined }];
}

function destinationIsLocal(d: AiRoleDestination, litellm: LiteLlmLocality): boolean {
  if (d.role === "presidio") return presidioIsLocal(d.baseUrl);
  return isLocalAiProvider(d.provider, d.baseUrl, d.model, litellm);
}

/**
 * The roles among `destinations` whose address is not on this machine, in the same order, each named
 * once (#3142: a saved and an in-flight Watson can both be external). `env` is
 * the settings in force: it holds the LiteLLM models declared local (#3124). A change to that list
 * flags a pending restart (#3121), which already withholds the "local" verdict until the restart.
 */
export function externalAiRoles(
  destinations: readonly AiRoleDestination[],
  env: EnvSource,
): AiRoleDestination["role"][] {
  const litellm = liteLlmLocality(env);
  const roles = destinations.filter((d) => !destinationIsLocal(d, litellm)).map((d) => d.role);
  return [...new Set(roles)];
}
