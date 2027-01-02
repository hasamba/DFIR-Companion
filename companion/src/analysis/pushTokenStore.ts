import { randomBytes } from "node:crypto";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { restrictToOwner } from "../storage/restrictToOwner.js";
import { PUSH_TOKEN_FILE } from "./caseSecretPaths.js";
import { readStateJson } from "../storage/stateFileCorrupt.js";
import { isPlainObject, replaceStateFile } from "../storage/lenientRows.js";

// Per-case push token (#84): the shared secret an external tool presents in X-DFIR-Key to POST alerts
// to POST /cases/:id/push. Generated on demand from Settings (a global DFIR_PUSH_TOKEN also works and
// covers every case). Persisted to a side file so it survives the #1-gotcha restart. NOT part of
// InvestigationState, and excluded from the snapshot allowlist — it's a machine secret, not case data.

// The token is an ingest credential, so no other local account may read it (#3863).
const SECRET_FILE_MODE = 0o600;

export interface PushTokenRecord {
  token: string;
  createdAt: string; // ISO
}

// A URL-safe high-entropy token (32 hex chars = 128 bits). Standalone so the route can mint one and
// the store just persists it (keeps the store I/O-only + the crypto call easy to reason about).
export function generatePushToken(): string {
  return randomBytes(16).toString("hex");
}

const isTokenRecord = (v: unknown): boolean => isPlainObject(v) && typeof v.token === "string";

export class PushTokenStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), PUSH_TOKEN_FILE);
  }

  // The case's token, or null when none has been generated (never throws on a missing file).
  async get(caseId: string): Promise<PushTokenRecord | null> {
    const file = this.path(caseId);
    try {
      const parsed = (await readStateJson(file, {
        caseId,
        file: PUSH_TOKEN_FILE,
        consequence: "Create a new push key for this case.",
      })) as PushTokenRecord | undefined;
      if (parsed === undefined) return null;
      // A token written before #3863 sits at the umask (often 0644); tighten it on first use. Per
      // case, as there is no single file to fix at construction; a no-op once the file is 0600.
      restrictToOwner(file);
      if (parsed && typeof parsed.token === "string" && parsed.token.trim()) {
        return { token: parsed.token.trim(), createdAt: String(parsed.createdAt ?? "") };
      }
      return null;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw err;
    }
  }

  // Set (or rotate) the token. `now` is injected so the store has no clock dependency.
  async set(caseId: string, token: string, now: string): Promise<PushTokenRecord> {
    const rec: PushTokenRecord = { token: String(token).trim(), createdAt: now };
    await replaceStateFile(this.path(caseId), JSON.stringify(rec, null, 2), isTokenRecord, {
      mode: SECRET_FILE_MODE,
    });
    return rec;
  }

  // Remove the token (disables per-case push for this case; a global DFIR_PUSH_TOKEN still applies).
  async clear(caseId: string): Promise<void> {
    const empty = JSON.stringify({ token: "", createdAt: "" }, null, 2);
    await replaceStateFile(this.path(caseId), empty, isTokenRecord, { mode: SECRET_FILE_MODE });
  }
}
