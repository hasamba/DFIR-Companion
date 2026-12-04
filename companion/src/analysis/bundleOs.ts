// One bundle = one operating system (#3336). A Velociraptor bundle is a recipe for ONE kind of host:
// its hunt targets that OS, and an offline collector is built for it. This module holds the OS rules
// that both the store (guessing an OS for an old bundle) and the run / collector paths (leaving out
// artifacts for another OS) share, so the two can never disagree about which artifact is which.

export type BundleOs = "windows" | "linux" | "macos";

export const BUNDLE_OS_VALUES: readonly BundleOs[] = ["windows", "linux", "macos"];

/** True for one of the three bundle OS values. */
export function isBundleOs(v: unknown): v is BundleOs {
  return typeof v === "string" && (BUNDLE_OS_VALUES as readonly string[]).includes(v);
}

// Velociraptor names an artifact's OS in its first dotted segment. DetectRaptor ships its own copy of
// each family under a `DetectRaptor.` prefix, so that prefix is stripped first. `Generic.`, `Custom.`,
// `Server.` and anything else say nothing about the OS: they are neutral and fit every bundle.
const OS_PREFIXES: ReadonlyArray<readonly [string, BundleOs]> = [
  ["windows.", "windows"],
  ["linux.", "linux"],
  ["macos.", "macos"],
];

/** The OS an artifact name belongs to, or undefined when its name does not tell (neutral). */
export function artifactOs(name: string): BundleOs | undefined {
  const n = String(name ?? "")
    .trim()
    .toLowerCase()
    .replace(/^detectraptor\./, "");
  return OS_PREFIXES.find(([prefix]) => n.startsWith(prefix))?.[1];
}

/**
 * The single OS a list of artifacts is for, or undefined when it names none or more than one. Used to
 * guess the OS of a bundle saved before bundles had one; the analyst confirms the guess by saving.
 */
export function inferBundleOs(artifacts: readonly string[]): BundleOs | undefined {
  const seen = new Set<BundleOs>();
  for (const a of artifacts ?? []) {
    const os = artifactOs(a);
    if (os) seen.add(os);
  }
  return seen.size === 1 ? [...seen][0] : undefined;
}

/** An artifact fits a bundle OS when it is for that OS or neutral. */
export function artifactFitsOs(name: string, os: BundleOs): boolean {
  const own = artifactOs(name);
  return own === undefined || own === os;
}

/** Velociraptor's client OS value for a hunt's `os=` condition (macOS clients report "darwin"). */
export function huntOsFor(os: BundleOs): "windows" | "linux" | "darwin" {
  return os === "macos" ? "darwin" : os;
}

/** How the analyst reads a bundle OS. */
export function bundleOsLabel(os: BundleOs): string {
  return os === "windows" ? "Windows" : os === "linux" ? "Linux" : "macOS";
}

interface OsScopable {
  name?: string;
  os?: BundleOs;
  artifacts: string[];
  params?: Record<string, Record<string, string>>;
  filters?: Record<string, string>;
  timeScopeParamNames?: Record<string, { start?: string; end?: string }>;
}

function pickKeys<T>(
  rec: Record<string, T> | undefined,
  keep: ReadonlySet<string>,
): Record<string, T> | undefined {
  if (!rec) return undefined;
  const out: Record<string, T> = Object.create(null);
  for (const [k, v] of Object.entries(rec)) if (keep.has(k)) out[k] = v;
  return Object.keys(out).length ? out : undefined;
}

/**
 * The bundle as it runs on its own OS: artifacts for another OS left out (possible only in an old
 * override of a built-in), and their params / filters / time-scope names dropped with them — a
 * stale params key would otherwise make the hunt spec refuse the launch, or re-add the artifact to
 * a collector. `osExcludedArtifacts` names what was left out so the caller can say how many. A bundle
 * with no OS is returned unchanged. Never mutates the input.
 */
export function scopeBundleToOs<T extends OsScopable>(
  bundle: T,
  log?: (line: string) => void,
): T & { osExcludedArtifacts: string[] };
export function scopeBundleToOs<T extends OsScopable>(
  bundle: T | null,
  log?: (line: string) => void,
): (T & { osExcludedArtifacts: string[] }) | null;
export function scopeBundleToOs<T extends OsScopable>(
  bundle: T | null,
  log?: (line: string) => void,
): (T & { osExcludedArtifacts: string[] }) | null {
  if (!bundle) return null;
  const scoped = scopeOnly(bundle);
  for (const note of osExcludedNotes(scoped)) log?.(`[velociraptor] bundle "${bundle.name ?? ""}": ${note}`);
  return scoped;
}

function scopeOnly<T extends OsScopable>(bundle: T): T & { osExcludedArtifacts: string[] } {
  const os = bundle.os;
  if (!os) return { ...bundle, osExcludedArtifacts: [] };
  const artifacts = bundle.artifacts.filter((a) => artifactFitsOs(a, os));
  const excluded = bundle.artifacts.filter((a) => !artifactFitsOs(a, os));
  if (!excluded.length) return { ...bundle, osExcludedArtifacts: [] };
  const keep = new Set(artifacts);
  return {
    ...bundle,
    artifacts,
    params: pickKeys(bundle.params, keep),
    filters: pickKeys(bundle.filters, keep),
    timeScopeParamNames: pickKeys(bundle.timeScopeParamNames, keep),
    osExcludedArtifacts: excluded,
  };
}

/**
 * The OS a bundle hunt targets. A bundle with an OS always hunts that OS, whatever the request asks
 * (the run form no longer offers a choice for it). A bundle with no OS keeps the analyst's free
 * choice from the request, limited to Velociraptor's three client OS values.
 */
export function bundleHuntOs(
  bundle: { os?: BundleOs },
  requested: unknown,
): "windows" | "linux" | "darwin" | undefined {
  if (bundle.os) return huntOsFor(bundle.os);
  const r = String(requested ?? "");
  return r === "windows" || r === "linux" || r === "darwin" ? r : undefined;
}

/** The log line for artifacts left out because they are for another OS — none when nothing was. */
export function osExcludedNotes(bundle: { os?: BundleOs; osExcludedArtifacts: string[] }): string[] {
  const n = bundle.osExcludedArtifacts.length;
  if (!n || !bundle.os) return [];
  return [
    `${n} artifact(s) for another OS left out of this ${bundleOsLabel(bundle.os)} bundle: ${bundle.osExcludedArtifacts.slice(0, 10).join(", ")}`,
  ];
}
