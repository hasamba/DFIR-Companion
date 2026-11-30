// #3121: is a saved AI change waiting for a restart?
//
// The analysis pipeline builds its AI models (screenshots, synthesis, its fallback, second opinion,
// referee, light tasks, VQL hunts) ONCE at startup, from the env as it was then. A Settings save
// reloads DFIR_AI_* / DFIR_VISION_* into process.env but deliberately does not rebuild the pipeline
// (composition/settingsReload.ts). Diagnostics reads process.env, so without this it would describe
// the SAVED settings — and could say "case data stays on this machine" while synthesis still sends
// to a hosted provider until a restart.
//
// The startup snapshot holds a hash of every AI setting the pipeline was built from (keys included,
// so a rotated key or a new timeout also counts) and the places those roles send case data. It
// never holds a plaintext key. Watson (DFIR_AI_WATSON_*) and Jev (DFIR_JEV_*) are built per request,
// so their saved settings apply to the next request and are left out of the comparison. A round or
// review already queued or running keeps the provider it started with; it is counted separately while
// it lasts (inFlightAiDestinations.ts, #3142).
import { createHash } from "node:crypto";
import { VISION_ENV_SUFFIXES, legacyVisionAlias, visionEnv, type EnvSource } from "../config/aiEnv.js";
import { activeAiRoleDestinations, presidioDestination, type AiRoleDestination } from "./localAiProvider.js";

// DFIR_PRESIDIO_: the Presidio client (#3122 counts it as a destination) is built at startup too.
const AI_PREFIXES = ["DFIR_AI_", "DFIR_VISION_", "DFIR_PRESIDIO_"] as const;
const LIVE_PREFIX = "DFIR_AI_WATSON_";
// Read on every call, never captured at startup: a save is already live, so no restart is owed.
const PER_CALL_KEYS: ReadonlySet<string> = new Set(["DFIR_AI_SYNTH_MAX_EVENTS", "DFIR_AI_DEBUG_USAGE"]);

export interface AiStartupSnapshot {
  /** Normalized AI setting name → sha256 of its value. Never a plaintext value. */
  readonly fingerprint: Readonly<Record<string, string>>;
  /** Where the startup-built (non-Watson) roles send case data. Never carries a key. */
  readonly pipelineDestinations: readonly AiRoleDestination[];
  /** A remote Presidio analyzer the startup client sends to (#3122); empty when local or unset. */
  readonly presidioDestinations: readonly AiRoleDestination[];
}

const sha256 = (value: string): string => createHash("sha256").update(value).digest("hex");

/**
 * The AI settings the startup pipeline reads, as effective values. A blank is unset, as it is for
 * every AI role (config/aiEnv.ts, #3123) — Settings saves an untouched field as an empty value, so
 * treating blank as a value would flag every save. Legacy vision names fold into the new ones.
 */
function pipelineAiSettings(env: EnvSource): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, raw] of Object.entries(env)) {
    if (!AI_PREFIXES.some((p) => key.startsWith(p)) || key.startsWith(LIVE_PREFIX)) continue;
    if (PER_CALL_KEYS.has(key)) continue;
    if (key.startsWith("DFIR_VISION_") || isLegacyVisionKey(key)) continue; // folded below
    const value = raw?.trim();
    if (value) out[key] = value;
  }
  for (const suffix of VISION_ENV_SUFFIXES) {
    const value = visionEnv(env, suffix)?.trim();
    if (value) out[`DFIR_VISION_${suffix}`] = value;
  }
  return out;
}

function isLegacyVisionKey(key: string): boolean {
  return VISION_ENV_SUFFIXES.some((suffix) => legacyVisionAlias(`DFIR_VISION_${suffix}`) === key);
}

function fingerprintOf(env: EnvSource): Record<string, string> {
  return Object.fromEntries(Object.entries(pipelineAiSettings(env)).map(([k, v]) => [k, sha256(v)]));
}

/** Capture, at pipeline build time, what the running AI roles were built from. */
export function snapshotAiStartup(env: EnvSource): AiStartupSnapshot {
  return Object.freeze({
    fingerprint: Object.freeze(fingerprintOf(env)),
    pipelineDestinations: Object.freeze(activeAiRoleDestinations(env).filter((d) => d.role !== "watson")),
    presidioDestinations: Object.freeze(presidioDestination(env)),
  });
}

/** True when the saved AI settings differ from the ones the running pipeline was built with. */
export function aiRestartPending(startup: AiStartupSnapshot | undefined, env: EnvSource): boolean {
  if (!startup) return false;
  const now = fingerprintOf(env);
  const keys = new Set([...Object.keys(now), ...Object.keys(startup.fingerprint)]);
  for (const key of keys) if (now[key] !== startup.fingerprint[key]) return true;
  return false;
}

/**
 * Where case data goes RIGHT NOW: the startup pipeline's roles plus Watson as currently saved (it is
 * rebuilt per message). Only meaningful with a snapshot; without one the current env is all there is.
 */
export function liveAiRoleDestinations(
  startup: AiStartupSnapshot | undefined,
  env: EnvSource,
): AiRoleDestination[] {
  const current = activeAiRoleDestinations(env);
  if (!startup) return current;
  return [...startup.pipelineDestinations, ...current.filter((d) => d.role === "watson")];
}

/** The Presidio analyzer that receives text now: the startup client's while a snapshot exists. */
export function livePresidioDestinations(
  startup: AiStartupSnapshot | undefined,
  env: EnvSource,
): AiRoleDestination[] {
  return startup ? [...startup.presidioDestinations] : presidioDestination(env);
}
