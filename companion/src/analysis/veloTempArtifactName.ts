// Names for the temporary CLIENT artifacts a hunt or single-host collection registers (#3323).
//
// Each launch registers a definition with artifact_set and then schedules it BY NAME. A name built
// only from the description let two overlapping launches whose descriptions share a prefix (the same
// artifact on the same long host name, different UTC windows) register over each other, so one
// request could run with the other's query. The name now carries a digest of the rendered definition:
// two different definitions get different names (collision-resistant, 128 bits), and an identical
// definition reuses its name, which is harmless because it registers the same query.
//
// Nothing deletes these artifacts today. Because one name can serve several launches of the same
// definition, a future cleanup must never delete a name another flow or hunt may still be using.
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

/**
 * `<prefix><slug>.D<digest>`, where the digest is taken over `render(placeholder)` — the definition
 * exactly as it will be registered, with only its name held constant. The `D` keeps the digest part
 * from starting with a digit.
 */
export function tempArtifactName(
  prefix: string,
  description: string,
  render: (name: string) => string,
): string {
  const digest = createHash("sha256").update(render(NAME_PLACEHOLDER)).digest("hex").slice(0, DIGEST_HEX);
  return `${prefix}${slugify(description)}.D${digest}`;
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
