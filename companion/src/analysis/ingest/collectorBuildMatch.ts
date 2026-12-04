/**
 * Which offline-collector build of this case a returned collection zip came from (#3336). Pure.
 *
 * A collector built by the companion writes `…-c<first 8 characters of the build id>` at the end of
 * its output file name. That suffix is only a HINT: it orders the passwords to try, and it PROPOSES a
 * link to the build. The build's `superTimelineOnly` applies only when the link is confirmed — the
 * suffix names exactly one build of this case AND the collection's own artifact list (from
 * `collection_context.json`) is the build's artifact list. Anything less imports normally and says
 * "Could not confirm which collector made this zip".
 */

/** One collector build of a case, as the collector-build store hands it to the importer. */
export interface CollectorBuildSecret {
  buildId: string;
  /** The build's password, when it was built with one the companion generated. */
  password?: string;
  artifacts: string[];
  superTimelineOnly: boolean;
  bundleId: string;
}

/** The case's collector builds, injected by the composition root; none when it is not wired. */
export type CollectorBuildSecrets = (caseId: string) => Promise<CollectorBuildSecret[]>;

export const NO_COLLECTOR_BUILDS: CollectorBuildSecrets = async () => [];

export const UNCONFIRMED_COLLECTOR = "Could not confirm which collector made this zip";

export const BUILD_SUFFIX_CHARS = 8;

/** The builds whose `-c<id>` suffix ends the zip's file name (extension and a `_N` copy suffix aside). */
export function buildsNamedBy(
  fileName: string,
  builds: readonly CollectorBuildSecret[],
): CollectorBuildSecret[] {
  const base = fileName.split(/[\\/]/).pop() ?? fileName;
  const stem = base.replace(/\.zip$/i, "");
  const stems = [stem, stem.replace(/_\d+$/, "")];
  return builds.filter((b) => {
    const id = b.buildId.slice(0, BUILD_SUFFIX_CHARS);
    return id.length === BUILD_SUFFIX_CHARS && stems.some((s) => s.endsWith(`-c${id}`));
  });
}

/** Passwords to try, in order: the named builds', then the case's other builds', then the analyst's. */
export function passwordCandidates(
  fileName: string,
  builds: readonly CollectorBuildSecret[],
  typed?: string,
): { password: string; source: "build" | "analyst"; buildId?: string }[] {
  const named = buildsNamedBy(fileName, builds);
  const ordered = [...named, ...builds.filter((b) => !named.includes(b))];
  const out: { password: string; source: "build" | "analyst"; buildId?: string }[] = [];
  const seen = new Set<string>();
  for (const b of ordered) {
    if (!b.password || seen.has(b.password)) continue;
    seen.add(b.password);
    out.push({ password: b.password, source: "build", buildId: b.buildId });
  }
  if (typed && !seen.has(typed)) out.push({ password: typed, source: "analyst" });
  return out;
}

export interface CollectorLink {
  /** The build the zip is confirmed to come from; absent when it could not be confirmed. */
  build?: CollectorBuildSecret;
  superTimelineOnly: boolean;
  /** Set when the link was not confirmed: the analyst-facing note. */
  note?: string;
}

const sameSet = (a: readonly string[], b: readonly string[]): boolean => {
  const x = new Set(a);
  const y = new Set(b);
  return x.size === y.size && [...x].every((v) => y.has(v));
};

/** Confirm the zip's build from its file name and its own artifact list; see the file header. */
export function linkCollectorBuild(
  fileName: string,
  builds: readonly CollectorBuildSecret[],
  collected: readonly string[] | null,
): CollectorLink {
  const named = buildsNamedBy(fileName, builds);
  if (named.length !== 1 || !collected || !sameSet(named[0].artifacts, collected))
    return { superTimelineOnly: false, note: UNCONFIRMED_COLLECTOR };
  return { build: named[0], superTimelineOnly: named[0].superTimelineOnly };
}
