// The hunt() call for a bundle, built in ONE place. A connected Run sends it through the API
// (velociraptorApi.launchArtifactHunt); "Copy as VQL" hands the same clauses to the analyst to paste
// into a Velociraptor notebook when the companion cannot reach the server (manualVql.ts). Keeping both
// on this builder is what keeps the pasted hunt identical to the one Run would have started.
import { ARTIFACT_RE } from "./artifactRefs.js";
import { oneLine } from "./huntArtifactYaml.js";
import * as tgt from "./huntTarget.js";
import { buildHuntSpecDict, HuntSpecError, type HuntSpecCheck } from "./huntSpec.js";
import { normalizeCpuLimitPercent } from "../../analysis/huntCpuLimit.js";

export const DEFAULT_HUNT_EXPIRY_SECONDS = 3_600;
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

export interface BundleHuntInput {
  artifacts: readonly string[];
  description: string;
  target?: tgt.HuntTargetInput;
  timeoutSeconds?: number;
  cpuLimit?: number; // the hunt's CPU Limit Percent (1..100); unset = no limit
  params?: Record<string, Record<string, string>>;
  paramCheck?: HuntSpecCheck; // the bundle pre-flight: what it left out, and each artifact's parameters
  expirySeconds?: number;
}

export interface BundleHuntParts {
  names: string[];
  /** Every hunt() clause except `artifacts=` and `spec=`, in launch order. */
  clauses: string[];
  /** The per-artifact parameters as a VQL `dict(...)` expression, or undefined when there are none. */
  specDict?: string;
  targeting: tgt.HuntTargetPlan;
}

/** Validate a bundle hunt and build its clauses. Throws HuntSpecError on a bad artifact or parameter. */
export function bundleHuntParts(input: BundleHuntInput): BundleHuntParts {
  const names = (input.artifacts ?? []).map((a) => String(a ?? "").trim()).filter(Boolean);
  if (names.length === 0) throw new Error("no artifacts to hunt");
  for (const n of names) {
    if (!ARTIFACT_RE.test(n)) throw new HuntSpecError(`invalid artifact name: ${n}`);
  }
  const expires = normalizeHuntExpirySeconds(input.expirySeconds); // relative; defaults to one hour
  const clauses = [
    `description='${oneLine("DFIR Companion: " + input.description)}'`,
    `expires=now() + ${expires}`,
  ];
  const targeting = tgt.huntTargetClauses(input.target ?? {}); // labels win over the OS (#3387)
  clauses.push(...targeting.clauses);
  const timeout = Number(input.timeoutSeconds);
  if (Number.isFinite(timeout) && timeout > 0) clauses.push(`timeout=${Math.floor(timeout)}`); // collection timeout (s)
  const cpu = normalizeCpuLimitPercent(input.cpuLimit); // a number only — never raw input in VQL
  if (cpu !== undefined) clauses.push(`cpu_limit=${cpu}`);
  const specDict = buildHuntSpecDict(names, input.params, input.paramCheck); // e.g. Hayabusa RuleLevel
  return { names, clauses, ...(specDict ? { specDict } : {}), targeting };
}

/** The one-statement program a connected Run sends. */
export function bundleHuntProgram(parts: BundleHuntParts): string {
  const [description, ...rest] = parts.clauses;
  const all = [
    description,
    `artifacts=[${parts.names.map((n) => `'${n}'`).join(", ")}]`,
    ...rest,
    ...(parts.specDict ? [`spec=${parts.specDict}`] : []),
  ];
  return `SELECT hunt(${all.join(", ")}) AS Hunt FROM scope()`;
}
