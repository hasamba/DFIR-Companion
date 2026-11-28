import { afterEach, describe, expect, it } from "vitest";
import {
  buildLightProvider,
  buildSecondOpinionProvider,
  buildSynthesisProvider,
  buildVelociraptorProvider,
  resolveReconcileReferee,
  synthesisFallbackConfig,
} from "../../src/composition/aiProviders.js";
import { buildWatsonProvider } from "../../src/composition/watsonProvider.js";
import { activeAiRoleDestinations } from "../../src/analysis/localAiProvider.js";

// #3115: Diagnostics judges each AI role by the provider and model its builder really uses. These
// cases pin the diagnostics view's activity rules to the builders' own gates, so the two cannot drift.

type Env = Record<string, string>;
const saved = { ...process.env };

/** Run the process.env-reading builders against `env` only (every DFIR_* key replaced). */
function useEnv(env: Env): void {
  for (const k of Object.keys(process.env)) if (k.startsWith("DFIR_")) delete process.env[k];
  Object.assign(process.env, env);
}

afterEach(() => {
  for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
  Object.assign(process.env, saved);
});

const BASE: Env = { DFIR_VISION_PROVIDER: "openai", DFIR_VISION_MODEL: "v" };
const CASES: Env[] = [
  BASE,
  { ...BASE, DFIR_AI_SYNTH_PROVIDER: "anthropic", DFIR_AI_SYNTH_MODEL: "s" },
  { ...BASE, DFIR_AI_SYNTH_FALLBACK_MODEL: "fb" },
  { ...BASE, DFIR_AI_SYNTH_FALLBACK_MODEL: "v" }, // the synthesis model itself: refused
  { ...BASE, DFIR_AI_SYNTH_FALLBACK_PROVIDER: "gemini", DFIR_AI_SYNTH_FALLBACK_MODEL: "v" },
  { ...BASE, DFIR_AI_WATSON_PROVIDER: "anthropic" }, // Watson off: another provider, no model
  { ...BASE, DFIR_AI_WATSON_PROVIDER: "anthropic", DFIR_AI_WATSON_MODEL: "w" },
  { ...BASE, DFIR_AI_WATSON_MODEL: "w" },
  { ...BASE, DFIR_AI_SECOND_OPINION_MODEL: "b", DFIR_AI_RECONCILE_MODEL: "ref" },
  { ...BASE, DFIR_AI_SECOND_OPINION_MODEL: "b", DFIR_AI_RECONCILE_MODEL: "same-as-b" },
  { ...BASE, DFIR_AI_RECONCILE_MODEL: "ref" }, // custom referee, model B off
  { ...BASE, DFIR_AI_LIGHT_PROVIDER: "litellm", DFIR_AI_LIGHT_MODEL: "small" },
  { ...BASE, DFIR_AI_VELO_PROVIDER: "ollama", DFIR_AI_VELO_MODEL: "q" },
];

/** [provider, model] the diagnostics view names for a role, or undefined when it counts it as off. */
function named(env: Env, role: string): [string, string | undefined] | undefined {
  const d = activeAiRoleDestinations(env).find((x) => x.role === role);
  return d ? [d.provider, d.model] : undefined;
}

describe("activeAiRoleDestinations matches the provider builders", () => {
  it.each(CASES)("same provider and model per role for %o", (env) => {
    useEnv(env);
    const pair = (p: { name: string; model?: string } | undefined) => (p ? [p.name, p.model] : undefined);
    expect(named(env, "synthesis")).toEqual(pair(buildSynthesisProvider(env)));
    expect(named(env, "watson")).toEqual(pair(buildWatsonProvider(env)));
    const fb = synthesisFallbackConfig(env);
    expect(named(env, "synthesis-fallback")).toEqual(fb ? [fb.provider, fb.model] : undefined);
    expect(named(env, "second-opinion")).toEqual(pair(buildSecondOpinionProvider()));
    expect(named(env, "light")).toEqual(pair(buildLightProvider()));
    expect(named(env, "velociraptor")).toEqual(pair(buildVelociraptorProvider()));
    // A custom referee builds whether or not model B is on: a saved referee failure can be retried.
    const ref = resolveReconcileReferee(env);
    const refActive = ref.kind === "custom" && ref.provider !== undefined;
    expect(named(env, "reconcile")).toEqual(refActive ? [ref.provider!.name, ref.label] : undefined);
  });
});
