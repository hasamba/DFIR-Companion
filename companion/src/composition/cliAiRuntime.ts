/**
 * The AI runtime the maintenance CLIs (`npm run reanalyze`) build — the SAME provider resolution and
 * screenshot protection a server run wires (#3114). Before this, reanalyze built its providers from
 * raw env values (missing the per-provider DFIR_AI_BASE_URL_<PROVIDER>, so a local daemon could fall
 * back to a hosted endpoint) and its pipeline had no OCR runner, so screenshots re-sent to a cloud
 * vision model were never redacted.
 *
 * CLI flags are applied as env overrides on a COPY of the environment, so the provider and the
 * "is the vision model local?" decision are both read from one env and cannot disagree.
 */
import { dirname, join } from "node:path";
import { ClockSkewStore } from "../analysis/clockSkewStore.js";
import { IncidentTypeStore } from "../analysis/incidentTypeStore.js";
import { KevStore } from "../analysis/kevStore.js";
import { presidioFromEnv } from "./presidioFromEnv.js";
import { buildProvider, buildSynthesisProvider, buildRuntimePipeline } from "./aiProviders.js";
import { visionAiIsLocal } from "../analysis/localAiProvider.js";
import { TesseractOcrRunner, type OcrRunner } from "../analysis/ocrRedact.js";
import { AI_ROLE_SOURCES, resolveAiRoleSetting, visionEnv } from "../config/aiEnv.js";
import { deriveKnownEntities } from "../analysis/anonymize.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import type { AIProvider } from "../providers/provider.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { AnalysisPipeline } from "../analysis/pipeline.js";
import { cliCaseFleetInventory, type CliFleet } from "./cliFleetInventory.js";

/** Command-line overrides for the vision (screenshot) and synthesis models. Blank → not overridden. */
export interface CliAiOverrides {
  provider?: string;
  model?: string;
  key?: string;
  baseUrl?: string;
  synthProvider?: string;
  synthModel?: string;
  synthKey?: string;
  synthBaseUrl?: string;
}

// Each CLI flag lands on the env name the server reads for that role.
const OVERRIDE_ENV_NAMES: Readonly<Record<keyof CliAiOverrides, string>> = {
  provider: "DFIR_VISION_PROVIDER",
  model: "DFIR_VISION_MODEL",
  key: "DFIR_VISION_KEY",
  baseUrl: "DFIR_VISION_BASE_URL",
  synthProvider: "DFIR_AI_SYNTH_PROVIDER",
  synthModel: "DFIR_AI_SYNTH_MODEL",
  synthKey: "DFIR_AI_SYNTH_KEY",
  synthBaseUrl: "DFIR_AI_SYNTH_BASE_URL",
};

/** A new env with the CLI overrides applied; the input is never mutated. */
export function applyCliAiOverrides(env: NodeJS.ProcessEnv, overrides: CliAiOverrides): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = { ...env };
  for (const [flag, name] of Object.entries(OVERRIDE_ENV_NAMES) as [keyof CliAiOverrides, string][]) {
    const value = overrides[flag]?.trim();
    if (value) out[name] = value;
  }
  return out;
}

export interface CliRoleSummary {
  provider: string | undefined;
  model: string | undefined;
  baseUrl: string | undefined;
}

/** Where a role sends, for the CLI banner: the base URL's origin, or the provider's own default. */
export function describeDestination(role: CliRoleSummary): string {
  const raw = role.baseUrl?.trim();
  if (!raw) return "provider default endpoint";
  try {
    return new URL(raw).origin;
  } catch {
    return "invalid base URL";
  }
}

export interface CliAiRuntime {
  provider: AIProvider | undefined;
  synthesisProvider: AIProvider | undefined;
  /** Present only when the vision model is NOT local — exactly the server's rule (aiRuntime.ts). */
  ocrRunner: OcrRunner | undefined;
  visionIsLocal: boolean;
  /** The Presidio gate, when DFIR_PRESIDIO_URL is set (presidioFromEnv.ts). */
  presidio: ReturnType<typeof presidioFromEnv>;
  vision: CliRoleSummary;
  synthesis: CliRoleSummary;
  /** True when synthesis runs on a different provider or model than screenshot extraction. */
  twoTier: boolean;
}

export interface CliAiRuntimeOptions {
  /** Test seam: the OCR runner built for an external vision model. Defaults to Tesseract. */
  ocrRunnerFactory?: () => OcrRunner;
}

export function buildCliAiRuntime(env: NodeJS.ProcessEnv, opts: CliAiRuntimeOptions = {}): CliAiRuntime {
  const visionIsLocal = visionAiIsLocal(env);
  const vision: CliRoleSummary = {
    provider: visionEnv(env, "PROVIDER"),
    model: visionEnv(env, "MODEL"),
    baseUrl: resolveAiRoleSetting(env, "vision", "BASE_URL"),
  };
  const synthesis: CliRoleSummary = {
    provider: AI_ROLE_SOURCES.synthesis.provider(env),
    model: env.DFIR_AI_SYNTH_MODEL ?? vision.model,
    baseUrl: resolveAiRoleSetting(env, "synthesis", "BASE_URL"),
  };
  const ocrRunner = visionIsLocal ? undefined : (opts.ocrRunnerFactory ?? (() => new TesseractOcrRunner()))();
  return {
    provider: buildProvider(env),
    synthesisProvider: buildSynthesisProvider(env),
    ocrRunner,
    visionIsLocal,
    presidio: presidioFromEnv(env),
    vision,
    synthesis,
    twoTier: synthesis.provider !== vision.provider || synthesis.model !== vision.model,
  };
}

export interface CliPipelineParams {
  store: CaseStore;
  stateStore: StateStore;
  runtime: Pick<CliAiRuntime, "provider" | "synthesisProvider" | "ocrRunner" | "presidio">;
  /** Test seam; defaults to the case's screenshot loader. */
  imageLoader?: Parameters<typeof buildRuntimePipeline>[0]["imageLoader"];
  /**
   * The case's state from before `--reset` emptied it. Its hosts and users stay masked while the
   * rebuild runs, so OCR still redacts a name only the old timeline knew.
   */
  priorState?: InvestigationState;
  /**
   * The case's Velociraptor client list, read like the server reads it (#3126). Defaults to the
   * read-only loader over `store.casesRoot`; pass one only to read back what the gate saw.
   */
  fleet?: CliFleet;
}

/** The pipeline through the server's own wiring, with the runtime's OCR runner installed. */
export function buildCliPipeline(params: CliPipelineParams): AnalysisPipeline {
  return buildRuntimePipeline({
    provider: params.runtime.provider,
    synthesisProvider: params.runtime.synthesisProvider,
    stateStore: params.stateStore,
    store: params.store,
    imageLoader: params.imageLoader,
    ocrRunner: params.runtime.ocrRunner,
    presidio: params.runtime.presidio,
    // What synthesis reads besides the case folder, from the same places as the server's.
    clockSkewStore: new ClockSkewStore(params.store),
    incidentTypeStore: new IncidentTypeStore(params.store, join(beside(params.store), "incident-types")),
    kevStore: new KevStore(join(beside(params.store), "kev", "catalog.json")),
    velociraptorClientStore: (params.fleet ?? cliCaseFleetInventory(params.store.casesRoot)).fleet,
    extraRawNames: params.priorState ? priorNames(params.priorState) : undefined,
  });
}

/** The folder that holds the shared data: the one beside the cases root. */
const beside = (store: CaseStore): string => dirname(store.casesRoot);

function priorNames(state: InvestigationState): { hosts: string[]; usernames: string[] } {
  const known = deriveKnownEntities(state);
  return { hosts: [...known.hosts], usernames: [...(known.usernames ?? [])] };
}
