import { chmodSync, statSync } from "node:fs";
import { warnLine } from "../logging/serverLogger.js";

/**
 * Best-effort `chmod 0600` on an existing file that holds secrets.
 *
 * A mode passed on write only protects files written from then on. An install that first ran
 * before that left the file at the process umask (typically 0644, readable by every local
 * account), and it stays that way until something saves it again (#3856). Call this once at
 * startup or store construction to close that gap. Not on every read: the stat would sit on a
 * hot path for no gain.
 *
 * - Skipped on Windows, where POSIX modes are not meaningful (chmod only toggles read-only).
 * - A file already owner-only is left alone, so its ctime does not change.
 * - A missing file is not an error: there is nothing to protect yet.
 * - Any other failure (read-only mount, file owned by another user) is logged and swallowed, so
 *   it never stops the server from starting. The log names the path, never the contents.
 */
export function restrictToOwner(path: string): void {
  if (process.platform === "win32") return;
  try {
    if ((statSync(path).mode & 0o077) === 0) return;
    chmodSync(path, 0o600);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return;
    warnLine(`[DFIR] could not restrict ${path} to owner-only (0600): ${code ?? String(err)}`);
  }
}
