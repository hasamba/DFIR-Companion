// Building an offline collector with Velociraptor's Server.Utils.CreateCollector (#3336) — the PURE
// half: the CPU-type mapping, the server-definition check, the parameters sent, and the VQL program
// that launches the server flow. The I/O half (launch, poll, read the program back) is collectorServer.ts.
//
// SERVER-DRIVEN. CreateCollector's parameter names and choices have changed across Velociraptor
// releases, so nothing here is trusted blind: the connected server's own definition is read at build
// time and every parameter we send must exist on it — and, where it lists choices, our value must be
// one of them. A server whose definition differs fails the build with a message naming the parameter,
// before anything is launched.
//
// SECRETS STAY DATA. Every analyst-entered string (file name template, output folder, artifact
// parameter values, the password) goes into ONE JSON object, base64-encoded into the program, and is
// decoded server-side by parse_json(). Nothing is concatenated into VQL text, so no quote, backslash,
// newline or Unicode character can change the program. The base64 text is still a process argument of
// the `velociraptor query` child (the runner has no other channel), which is why the launch runs with
// verbose logging off and its program text is never logged.

import type { BundleOs } from "../../analysis/bundleOs.js";
import type { BundleCollectorSettings } from "../../analysis/bundleCollectorSettings.js";
import type { CollectorArch } from "../../analysis/collectorBuildStore.js";

export const CREATE_COLLECTOR_ARTIFACT = "Server.Utils.CreateCollector";

/** The CPU types offered per bundle OS, and the CreateCollector `OS` value each one maps to. */
const ARCHES: Record<BundleOs, ReadonlyArray<{ arch: CollectorArch; label: string; collectorOs: string }>> = {
  windows: [
    // Lab-verified on 0.77.3 (#3336): the OS choices are Windows, WindowsArm64, Linux, MacOS,
    // MacOSArm, Generic — there is no 32-bit Windows collector.
    { arch: "amd64", label: "64-bit (x64)", collectorOs: "Windows" },
    { arch: "arm64", label: "ARM64", collectorOs: "WindowsArm64" },
  ],
  linux: [{ arch: "amd64", label: "64-bit", collectorOs: "Linux" }],
  macos: [
    { arch: "arm64", label: "Apple Silicon", collectorOs: "MacOSArm" },
    { arch: "amd64", label: "Intel", collectorOs: "MacOS" },
  ],
};

export interface CollectorArchChoice {
  arch: CollectorArch;
  label: string;
  collectorOs: string;
}

/**
 * The CPU types the create form offers for a bundle OS: those whose CreateCollector OS value the
 * connected server lists. With no choice list from the server (older definitions) all are offered and
 * the build-time check still refuses one the server does not know. First entry = the default.
 */
export function collectorArchChoices(
  os: BundleOs,
  serverOsChoices?: readonly string[],
): CollectorArchChoice[] {
  const all = ARCHES[os] ?? [];
  if (!serverOsChoices || !serverOsChoices.length) return [...all];
  return all.filter((a) => serverOsChoices.includes(a.collectorOs));
}

/** The CreateCollector OS value for an OS + CPU type, or undefined for a pair that does not exist. */
export function collectorOsValue(os: BundleOs, arch: string): string | undefined {
  return (ARCHES[os] ?? []).find((a) => a.arch === arch)?.collectorOs;
}

/** A refusal caused by the connected server's CreateCollector, not the analyst: the build cannot run. */
export class CollectorServerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CollectorServerError";
  }
}

export interface CollectorDefinitionParam {
  name: string;
  type?: string;
  choices?: string[];
}

/** Parse the server's Server.Utils.CreateCollector definition row(s) into its parameters by name. */
export function parseCollectorDefinition(rows: readonly unknown[]): Map<string, CollectorDefinitionParam> {
  const row = rows.find(
    (r) => r && typeof r === "object" && (r as { name?: unknown }).name === CREATE_COLLECTOR_ARTIFACT,
  ) as { parameters?: unknown } | undefined;
  if (!row)
    throw new CollectorServerError(
      `The Velociraptor server has no ${CREATE_COLLECTOR_ARTIFACT} artifact, so it cannot build an offline collector`,
    );
  const out = new Map<string, CollectorDefinitionParam>();
  for (const p of Array.isArray(row.parameters) ? row.parameters : []) {
    if (!p || typeof p !== "object") continue;
    const r = p as { name?: unknown; type?: unknown; choices?: unknown };
    const name = String(r.name ?? "").trim();
    if (!name) continue;
    const choices = Array.isArray(r.choices) ? r.choices.map((c) => String(c)) : undefined;
    out.set(name, {
      name,
      ...(r.type ? { type: String(r.type).toLowerCase() } : {}),
      ...(choices && choices.length ? { choices } : {}),
    });
  }
  return out;
}

/** The parameters every build sends; all must exist on the server's definition. */
export const REQUIRED_COLLECTOR_PARAMS = [
  "OS",
  "artifacts",
  "parameters",
  "target",
  "encryption_scheme",
  "encryption_args",
  "opt_format",
  "opt_level",
  "opt_filename_template",
  "opt_output_directory",
  "opt_cpu_limit",
  "opt_timeout",
] as const;

/** Why the server's definition cannot build a collector at all (a required parameter is missing), or undefined. */
export function requiredParamsProblem(
  def: ReadonlyMap<string, CollectorDefinitionParam>,
): string | undefined {
  const missing = REQUIRED_COLLECTOR_PARAMS.find((n) => !def.has(n));
  return missing ? missingParamText(missing) : undefined;
}

const missingParamText = (name: string): string =>
  `This Velociraptor server's ${CREATE_COLLECTOR_ARTIFACT} has no "${name}" parameter — its version differs from the one the companion builds for, so no collector was built`;

/**
 * Check what we are about to send against the server's definition: every parameter must exist, and a
 * value must be one of the parameter's listed choices when it has any. Throws CollectorServerError
 * naming the first problem. The values of the free-text parameters are never echoed.
 */
export function checkAgainstDefinition(
  def: ReadonlyMap<string, CollectorDefinitionParam>,
  env: Readonly<Record<string, string>>,
): void {
  for (const name of Object.keys(env)) {
    const p = def.get(name);
    if (!p) throw new CollectorServerError(missingParamText(name));
    if (p.choices && !p.choices.includes(env[name]) && CHOICE_CHECKED.has(name))
      throw new CollectorServerError(
        `This Velociraptor server's ${CREATE_COLLECTOR_ARTIFACT} does not accept ${name}="${env[name]}" (it accepts: ${p.choices.join(", ")})`,
      );
  }
}
// Only fixed-vocabulary values are compared with the server's choice list; free text never is.
const CHOICE_CHECKED = new Set(["OS", "target", "encryption_scheme", "opt_format"]);

/** The OS values the server's definition lists, for collectorArchChoices. */
export function serverOsChoices(def: ReadonlyMap<string, CollectorDefinitionParam>): string[] | undefined {
  return def.get("OS")?.choices;
}

export interface CollectorEnvInput {
  collectorOs: string;
  artifacts: readonly string[];
  parameters?: Record<string, Record<string, string>>; // already OS- and pre-flight-filtered
  settings: Required<BundleCollectorSettings>;
  outputFileTemplate: string;
  timeoutSeconds?: number;
  password?: string; // set for "auto" and "analyst"; never for "none"
}

/** The -c<id> suffix that ties a returned collection zip to its build. */
export function buildIdSuffix(buildId: string): string {
  return `-c${buildId.replace(/[^A-Za-z0-9]/g, "").slice(0, 8)}`;
}

/**
 * The CreateCollector parameters for one build. `artifacts`, `parameters` and `encryption_args` are
 * JSON text, as the artifact declares them. `parameters` has one key per artifact sent and no other:
 * a stale key would make the collector collect an artifact the bundle left out.
 */
export function buildCollectorEnv(input: CollectorEnvInput): Record<string, string> {
  // Lab-verified (#3336): CreateCollector needs BOTH `artifacts` and `parameters`, and `parameters`
  // keyed by EVERY artifact sent (`{}` when it has none). Artifacts alone build a spec with
  // `Artifacts: {}` and an empty collection; parameters alone collect nothing either.
  const params: Record<string, Record<string, string>> = {};
  for (const artifact of input.artifacts) params[artifact] = { ...(input.parameters?.[artifact] ?? {}) };
  const encrypted = input.settings.encryption !== "none";
  if (encrypted && !input.password) throw new Error("an encrypted collector needs a password");
  const timeout = Number(input.timeoutSeconds);
  return {
    OS: input.collectorOs,
    artifacts: JSON.stringify([...input.artifacts]),
    parameters: JSON.stringify(params),
    target: "ZIP",
    encryption_scheme: encrypted ? "Password" : "None",
    // The server's own shape for the arguments (lab-verified): public_key empty for a password scheme.
    encryption_args: JSON.stringify({ public_key: "", password: encrypted ? input.password : "" }),
    opt_format: input.settings.format,
    opt_level: String(input.settings.compression),
    opt_filename_template: input.outputFileTemplate,
    opt_output_directory: input.settings.outputDirectory,
    opt_cpu_limit: String(input.settings.cpuLimit),
    opt_timeout: Number.isFinite(timeout) && timeout > 0 ? String(Math.floor(timeout)) : "0",
  };
}

/**
 * The VQL program that launches CreateCollector as a SERVER collection. The whole parameter set is
 * one base64 JSON literal (only [A-Za-z0-9+/=] reach the VQL text), decoded server-side.
 */
export function collectorLaunchProgram(env: Readonly<Record<string, string>>): string {
  const b64 = Buffer.from(JSON.stringify(env), "utf8").toString("base64");
  return (
    `LET spec <= parse_json(data=base64decode(string='${b64}'))\n` +
    `SELECT collect_client(client_id='server', artifacts='${CREATE_COLLECTOR_ARTIFACT}', env=spec) AS Flow FROM scope()`
  );
}

/** The VQL that reads the server's CreateCollector definition (a SERVER artifact). */
export const COLLECTOR_DEFINITION_VQL = `SELECT name, parameters FROM artifact_definitions(names='${CREATE_COLLECTOR_ARTIFACT}')`;

const COLLECTOR_PASSWORD_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

/** A 24-character password from crypto.randomBytes, unbiased (rejection sampling), no look-alikes. */
export function generateCollectorPassword(randomBytes: (n: number) => Buffer, length = 24): string {
  const n = COLLECTOR_PASSWORD_CHARS.length;
  const limit = 256 - (256 % n);
  let out = "";
  while (out.length < length) {
    for (const b of randomBytes(length * 2)) {
      if (b >= limit) continue;
      out += COLLECTOR_PASSWORD_CHARS[b % n];
      if (out.length === length) break;
    }
  }
  return out;
}
