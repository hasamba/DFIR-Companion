import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { restrictToOwner } from "../storage/restrictToOwner.js";

const SECRET_FILE = ".instance-secret";
const SECRET_LEN = 32;

/** Where the instance secret lives: `<casesRoot>/.instance-secret`. */
export function instanceSecretPath(casesRoot: string): string {
  return join(casesRoot, SECRET_FILE);
}

/** Load this installation's HMAC signing secret from `<casesRoot>/.instance-secret`,
 * generating and persisting a fresh one on first use. Synchronous and meant to be called
 * once at server startup (createApp is itself synchronous) — verification is stateless
 * (recompute the HMAC), so unlocked sessions survive a server restart as long as this file
 * is still present. If the file is missing or corrupt, a new secret is generated, which
 * invalidates every previously-issued unlock cookie (a safe fallback, not a security hole —
 * it just requires re-entering case passwords once). */
export function loadOrCreateInstanceSecret(casesRoot: string): Buffer {
  const path = instanceSecretPath(casesRoot);
  try {
    const hex = readFileSync(path, "utf8").trim();
    const secret = Buffer.from(hex, "hex");
    if (secret.length === SECRET_LEN) {
      restrictToOwner(path);
      return secret;
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  mkdirSync(casesRoot, { recursive: true });
  const secret = randomBytes(SECRET_LEN);
  writeFileSync(path, secret.toString("hex"), { encoding: "utf8", mode: 0o600 });
  // The mode above only applies when writeFileSync CREATES the file; on the corrupt-secret path
  // it is overwriting an existing one, whose mode is preserved.
  restrictToOwner(path);
  return secret;
}
