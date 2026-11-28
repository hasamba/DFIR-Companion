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
 * external for every provider (#3106 — ollama then targets hosted Ollama Cloud, and a LiteLLM proxy
 * on its default local port may still forward to a hosted model). A cloud-tagged model is external
 * even behind a loopback URL.
 */
export function isLocalAiProvider(
  name: string | undefined,
  baseUrl: string | undefined,
  model?: string,
): boolean {
  if (!URL_PROVIDERS.has((name ?? "").trim().toLowerCase())) return false;
  if (CLOUD_MODEL_TAG.test((model ?? "").trim())) return false;
  const trimmed = (baseUrl ?? "").trim();
  if (!trimmed) return false;
  const host = httpHostname(trimmed);
  return host !== undefined && isLoopbackHost(host);
}

/** Is the screenshot (vision) model on-box, judged by the base URL its provider is built with? */
export function visionAiIsLocal(env: EnvSource): boolean {
  return isLocalAiProvider(
    visionEnv(env, "PROVIDER"),
    resolveAiRoleSetting(env, "vision", "BASE_URL"),
    visionEnv(env, "MODEL"),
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

// The docker-compose.yml analyzer service: the sibling container on this machine. Settings' Presidio
// warning (public/js/dashboard-env-settings.js) treats it as local too.
const COMPOSE_PRESIDIO_HOST = "presidio-analyzer";

/** Is a Presidio analyzer URL on this machine? A malformed or non-http(s) URL is not (conservative). */
function presidioIsLocal(url: string | undefined): boolean {
  const host = httpHostname((url ?? "").trim());
  if (host === undefined) return false;
  return isLoopbackHost(host) || host.toLowerCase() === COMPOSE_PRESIDIO_HOST;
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

function destinationIsLocal(d: AiRoleDestination): boolean {
  if (d.role === "presidio") return presidioIsLocal(d.baseUrl);
  return isLocalAiProvider(d.provider, d.baseUrl, d.model);
}

/** The roles among `destinations` whose address is not on this machine, in the same order. */
export function externalAiRoles(destinations: readonly AiRoleDestination[]): AiRoleDestination["role"][] {
  return destinations.filter((d) => !destinationIsLocal(d)).map((d) => d.role);
}
