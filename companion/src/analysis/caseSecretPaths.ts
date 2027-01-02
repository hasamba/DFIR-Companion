/** The per-case file of offline-collector auto passwords (collectorBuildStore.ts writes it). */
export const COLLECTOR_SECRETS_FILE = "collector-build-secrets.json";

/** The per-case push token file (pushTokenStore.ts writes it) — the X-DFIR-Key for POST /cases/:id/push. */
export const PUSH_TOKEN_FILE = "push-token.json";

/**
 * The drop folder's import staging area (`drop/.hunt-zip-staging/`): hunt-zip members too large to
 * read into memory are staged here mid-import (composition/dropHuntExtract.ts). An import that is
 * killed leaves its staging file behind until the next sweep, and older builds of #3336 staged a
 * DECRYPTED collection here too — staged content, not case content, and never archived.
 */
export const HUNT_ZIP_STAGING = ".hunt-zip-staging";

// Files inside a case folder that hold a SECRET and never leave the instance (#3336).
//
// The two case archive writers — the encrypted .dfircase export (caseExportArchive.ts) and the
// closed-case ZIP (caseArchive.ts) — copy the whole case folder and, on purpose, never drop a file
// silently: an archive that omits case content while presenting itself as complete is the one
// outcome a forensic export must never produce. A secret is the exception, and the only one: the
// auto passwords of the case's offline collectors open collection zips, and an archive handed to a
// third party must not carry the key to every collection the case built. Backups never include it
// either (it is in NEVER_SNAPSHOT_STATE_FILES), and support bundles read only logs and import names.
// The second secret is the per-case push token (#3842): an ingest bearer credential, so anyone holding
// the archive could push forged events into the original case. An imported copy starts with no token.
//
// Matched as an exact case-relative path, never a bare name: an analyst-imported file that happens to
// be called the same thing is evidence and stays in the archive.

const SECRET_PATHS: readonly string[] = [`state/${COLLECTOR_SECRETS_FILE}`, `state/${PUSH_TOKEN_FILE}`];
/** Folders left out whole — the folder itself and everything under it. */
const SECRET_DIRS: readonly string[] = [`drop/${HUNT_ZIP_STAGING}`];

/** True for a case-relative path ("/" or "\\" separated) that holds a secret and is never archived. */
export function isCaseSecretPath(rel: string): boolean {
  const norm = String(rel ?? "").replace(/\\/g, "/");
  // A damaged secret file is kept aside as `<file>.corrupt-<stamp>`: the copy is just as secret.
  const named = norm.replace(/\.corrupt-[0-9TZ-]+$/, "");
  return SECRET_PATHS.includes(named) || SECRET_DIRS.some((d) => norm === d || norm.startsWith(`${d}/`));
}
