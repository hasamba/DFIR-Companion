/**
 * Which offline-collector build of this case a returned collection zip came from (#3336). Pure.
 *
 * A collector built by the companion writes `…-c<first 8 characters of the build id>` at the end of
 * its output file name. That suffix is only a HINT: it orders the passwords to try. Anyone can rename
 * a file, so the suffix never confirms a link on its own. What confirms it is the build's own
 * password: a zip opened by the auto password of one build came from that build's collector, so the
 * link is THAT build (renamed or not) and its `superTimelineOnly` applies — unless the suffix names a
 * DIFFERENT build, which is a contradiction: no link, "Could not confirm which collector made this
 * zip". A plain zip, or one opened by a password the analyst typed, is never confirmed: when its
 * suffix and its own artifact list (`collection_context.json`) both match a build, the import NAMES
 * that build as the likely source, but imports normally (no superTimelineOnly).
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
  /** The build the zip is confirmed to come from (its password opened it); absent otherwise. */
  build?: CollectorBuildSecret;
  superTimelineOnly: boolean;
  /** Set when the link was not confirmed: the analyst-facing note. */
  note?: string;
}

/** What opened the zip, as offlineCollectionOpen.ts reports it. Absent for a plain zip. */
export interface CollectionOpener {
  source: "build" | "analyst";
  buildId?: string;
}

const provisionalNote = (b: CollectorBuildSecret): string =>
  `${UNCONFIRMED_COLLECTOR}: its file name and artifact list match collector build ${b.buildId.slice(0, BUILD_SUFFIX_CHARS)} (bundle ${b.bundleId}), but not confirmed by that build's password, so it was imported normally`;

const sameSet = (a: readonly string[], b: readonly string[]): boolean => {
  const x = new Set(a);
  const y = new Set(b);
  return x.size === y.size && [...x].every((v) => y.has(v));
};

/** The zip's build: confirmed only by the build password that opened it; see the file header. */
export function linkCollectorBuild(
  fileName: string,
  builds: readonly CollectorBuildSecret[],
  collected: readonly string[] | null,
  opener?: CollectionOpener,
): CollectorLink {
  const unconfirmed = { superTimelineOnly: false, note: UNCONFIRMED_COLLECTOR };
  const named = buildsNamedBy(fileName, builds);
  if (opener?.source === "build") {
    const build = builds.find((b) => b.buildId === opener.buildId);
    if (!build || (named.length && !named.includes(build))) return unconfirmed;
    return { build, superTimelineOnly: build.superTimelineOnly };
  }
  if (named.length !== 1 || !collected || !sameSet(named[0].artifacts, collected)) return unconfirmed;
  return { superTimelineOnly: false, note: provisionalNote(named[0]) };
}
