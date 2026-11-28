import { AI_ROLE_SOURCES, roleOwnSetting, type AiRoleId, type EnvSource } from "../config/aiEnv.js";

// #3124: a LiteLLM base URL is the PROXY's address, not the model's — a proxy on loopback often
// forwards to a hosted model. A LiteLLM model is local only when the analyst lists it in
// DFIR_AI_LITELLM_LOCAL_MODELS, and that check follows the proxy URL, not the provider name: a role
// on another provider that sends to a LiteLLM proxy URL (its own, or one it inherits) is judged
// as LiteLLM too. A proxy URL is one entered FOR LiteLLM: the saved LiteLLM base URL, or a role's own
// base URL while that role is on litellm — never a URL a litellm role merely inherits from another
// provider, which would turn that provider's own address into a "proxy".
const LITELLM_LOCAL_MODELS_ENV = "DFIR_AI_LITELLM_LOCAL_MODELS";

/** What the locality judge needs to know about LiteLLM. Empty sets: nothing is declared local. */
export interface LiteLlmLocality {
  /** Model names the analyst declared on-box. Exact, trimmed; no wildcard. */
  readonly models: ReadonlySet<string>;
  /** Base URLs (normalized) that point at a LiteLLM proxy. */
  readonly proxyUrls: ReadonlySet<string>;
}

export const NO_LITELLM_LOCALITY: LiteLlmLocality = { models: new Set(), proxyUrls: new Set() };

/** Comparable form of a base URL: trimmed, lower-case, no trailing slash. Blank → undefined. */
export function normalizeProxyUrl(url: string | undefined): string | undefined {
  const trimmed = (url ?? "").trim().replace(/\/+$/, "").toLowerCase();
  return trimmed || undefined;
}

function declaredModels(env: EnvSource): ReadonlySet<string> {
  return new Set(
    (env[LITELLM_LOCAL_MODELS_ENV] ?? "")
      .split(",")
      .map((n) => n.trim())
      .filter((n) => n && n !== "*"),
  );
}

/** The saved LiteLLM URL plus the own base URL of every role set to the litellm provider. */
function proxyUrls(env: EnvSource): ReadonlySet<string> {
  const urls = new Set<string>();
  const add = (u: string | undefined): void => {
    const n = normalizeProxyUrl(u);
    if (n) urls.add(n);
  };
  add(env.DFIR_AI_BASE_URL_LITELLM);
  for (const role of Object.keys(AI_ROLE_SOURCES) as AiRoleId[]) {
    if (AI_ROLE_SOURCES[role].provider(env)?.trim().toLowerCase() === "litellm") {
      add(roleOwnSetting(env, role, "BASE_URL"));
    }
  }
  return urls;
}

/** Read the LiteLLM declarations from settings, for `isLocalAiProvider`. */
export function liteLlmLocality(env: EnvSource): LiteLlmLocality {
  return { models: declaredModels(env), proxyUrls: proxyUrls(env) };
}
