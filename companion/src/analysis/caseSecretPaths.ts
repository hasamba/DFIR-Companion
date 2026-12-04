/** The per-case file of offline-collector auto passwords (collectorBuildStore.ts writes it). */
export const COLLECTOR_SECRETS_FILE = "collector-build-secrets.json";

// Files inside a case folder that hold a SECRET and never leave the instance (#3336).
//
// The two case archive writers — the encrypted .dfircase export (caseExportArchive.ts) and the
// closed-case ZIP (caseArchive.ts) — copy the whole case folder and, on purpose, never drop a file
// silently: an archive that omits case content while presenting itself as complete is the one
// outcome a forensic export must never produce. A secret is the exception, and the only one: the
// auto passwords of the case's offline collectors open collection zips, and an archive handed to a
// third party must not carry the key to every collection the case built. Backups never include it
// either (it is in NEVER_SNAPSHOT_STATE_FILES), and support bundles read only logs and import names.
//
// Matched as an exact case-relative path, never a bare name: an analyst-imported file that happens to
// be called the same thing is evidence and stays in the archive.

const SECRET_PATHS: readonly string[] = [`state/${COLLECTOR_SECRETS_FILE}`];

/** True for a case-relative path ("/" or "\\" separated) that holds a secret and is never archived. */
export function isCaseSecretPath(rel: string): boolean {
  const norm = String(rel ?? "").replace(/\\/g, "/");
  return SECRET_PATHS.includes(norm);
}
