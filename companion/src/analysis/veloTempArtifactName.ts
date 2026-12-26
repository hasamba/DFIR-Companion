// Names for the temporary CLIENT artifacts a hunt or single-host collection registers (#3323).
//
// Each launch registers a definition with artifact_set and then schedules it BY NAME. A name built
// only from the description let two overlapping launches whose descriptions share a prefix (the same
// artifact on the same long host name, different UTC windows) register over each other, so one
// request could run with the other's query. The name now carries a digest of the rendered definition:
// two different definitions get different names (collision-resistant, 128 bits), and an identical
// definition reuses its name, which is harmless because it registers the same query.
//
// Because one name can serve several launches of the same definition, the cleanup (#3334,
// integrations/velociraptor/tempArtifactCleanup.ts) deletes a name only when no flow or hunt can still
// be using it, and a reader registers a deleted name again before it reads (tempArtifactEnsure.ts).
import { createHash } from "node:crypto";

const SLUG_MAX = 48;
const DIGEST_HEX = 32; // 128 bits
// Stands in for the real name while hashing, so the digest covers everything but the name itself.
const NAME_PLACEHOLDER = "Custom.Companion.NamePlaceholder";

/**
 * A readable name part from a description: alphanumerics, capped. Velociraptor refuses a name part
 * that starts with a digit, so such a slug gets a letter first.
 */
export function slugify(s: string): string {
  const slug =
    String(s || "")
      .replace(/[^A-Za-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, SLUG_MAX) || "Pivot";
  return /^[0-9]/.test(slug) ? `P${slug}` : slug;
}

// #4208: what a temporary artifact's rows are evidence of is decided by the query, never by the typed
// title. Only a whole-artifact query is evidence, as that artifact, and its name carries a mark that
// `slugify` cannot produce (it collapses every run of "_"), so no typed title can imitate it.
const WHOLE_MARK = "Whole__";
const QUERY_MARK = "Query__";
const WHOLE_QUERY_RE = /^\s*SELECT\s+\*\s+FROM\s+Artifact\.([A-Za-z]\w*(?:\.\w+)*)\(\s*\)\s*;?\s*$/i;
const OWN_ARTIFACT_RE = /^Custom\.(?:Collect|Hunt)\.Companion\./i;
// Never cut an artifact name: losing a trailing "Detection" would turn a hit feed into coverage.
const WHOLE_MAX = 120;
// The name shape of a one-computer collection launched before #4208: "Collect <artifact> on <host>".
const STORED_ONE_HOST_RE = /^Collect_(.+?)_on_/;
const TEMP_STEM_RE = /^Custom\.(Collect|Hunt)\.Companion\.([A-Za-z0-9_]+)/;

/**
 * The name part of a launch. `buttonArtifact` is set by the one-computer "Collect <artifact>" button,
 * whose time window puts parameters into the query.
 */
export function tempArtifactStem(
  prefix: string,
  description: string,
  statements: readonly string[],
  buttonArtifact?: string,
): string {
  const whole = statements.length === 1 ? WHOLE_QUERY_RE.exec(statements[0])?.[1] : undefined;
  const artifact = buttonArtifact ?? whole;
  if (artifact && artifact.length <= WHOLE_MAX && !OWN_ARTIFACT_RE.test(artifact))
    return `${WHOLE_MARK}${artifact.replace(/[^A-Za-z0-9]+/g, "_")}`;
  const slug = slugify(description);
  // A typed title must not look like a stored one-computer collection.
  return prefix.includes(".Collect.") && STORED_ONE_HOST_RE.test(slug) ? `${QUERY_MARK}${slug}` : slug;
}

/**
 * The evidence a row's artifact name stands for, or null when it stands for none. Any name that is not
 * a Companion temporary artifact is returned unchanged. `stored` holds the artifacts (with "_" for
 * ".") that the one-computer button collected under the old name shape.
 */
export function evidenceOfArtifactName(name: string, stored: ReadonlySet<string>): string | null {
  const m = TEMP_STEM_RE.exec(name);
  if (!m) return name;
  const [, kind, stem] = m;
  if (stem.startsWith(WHOLE_MARK)) return stem.slice(WHOLE_MARK.length);
  const old = kind === "Collect" ? STORED_ONE_HOST_RE.exec(stem)?.[1] : undefined;
  return old && stored.has(old) ? old : null;
}

/**
 * `<prefix><stem>.D<digest>`, where the digest is taken over `render(placeholder)` — the definition
 * exactly as it will be registered, with only its name held constant. The `D` keeps the digest part
 * from starting with a digit.
 */
export function tempArtifactName(
  prefix: string,
  description: string,
  render: (name: string) => string,
  stem: string = slugify(description),
): string {
  const digest = createHash("sha256").update(render(NAME_PLACEHOLDER)).digest("hex").slice(0, DIGEST_HEX);
  return `${prefix}${stem}.D${digest}`;
}

// A Companion temporary artifact name with its generated digest part, optionally followed by a source.
const TEMP_DIGEST_RE = /^(Custom\.(?:Collect|Hunt)\.Companion\.[A-Za-z0-9_]+)\.D[0-9a-f]{32}(?=\/|$)/;

/**
 * The name the importer labels and classifies rows by: a Companion temporary artifact without its
 * digest, any other name unchanged. The digest only keeps launches apart on the server; the same log
 * record collected by two launches must read as one event, and name-based rules ("…detection")
 * must see the readable name, so neither may depend on it.
 */
export function tempArtifactLabel(name: string): string {
  return name.replace(TEMP_DIGEST_RE, "$1");
}

// The same shape, anchored: a whole temporary artifact name, never a source-qualified ref.
const TEMP_NAME_RE = /^Custom\.(?:Collect|Hunt)\.Companion\.[A-Za-z0-9_]+\.D[0-9a-f]{32}$/;

/** True for a whole Companion temporary artifact name (`Custom.Hunt|Collect.Companion.<slug>.D<digest>`). */
export function isTempArtifactName(name: string): boolean {
  return TEMP_NAME_RE.test(String(name ?? ""));
}

/** The temporary artifact a ref names (`<name>` or `<name>/<source>`), or undefined for any other ref. */
export function tempArtifactBase(ref: string): string | undefined {
  const base = String(ref ?? "").split("/")[0];
  return isTempArtifactName(base) ? base : undefined;
}
