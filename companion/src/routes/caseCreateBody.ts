/**
 * Shape check for the POST /cases body.
 *
 * caseId used to be the only field whose TYPE was verified. `name`, `investigator` and
 * `aiProvider` went to disk as whatever the wire sent, and the failure then surfaced somewhere
 * else entirely — a numeric `name` reaches zipArchiveFilename's `(name ?? "").trim()` and 500s the
 * archive, long after the request that caused it, with nothing in the error naming the real cause.
 *
 * Lives in its own module rather than inline in routes/caseLifecycle.ts because that file is frozen
 * at its current length by the file-size ledger (#384).
 */
import { isValidCaseId } from "../storage/caseStore.js";
import { parseMainSourceOverride, SOURCE_FAMILIES } from "../analysis/caseMainSource.js";
import { hashCasePassword, MIN_CASE_PASSWORD_LENGTH } from "../analysis/casePassword.js";
import type { CasePasswordHash } from "../types.js";

export interface CaseCreateBody {
  caseId?: unknown;
  name?: unknown;
  investigator?: unknown;
  aiProvider?: unknown;
  serverSetId?: unknown;
  /** #2594: the main evidence source picked in the New case dialog — blank/null = Automatic. */
  mainSource?: unknown;
  /** The optional case password typed in the New case dialog — blank/absent = no password. */
  password?: unknown;
}

/** The rejection message, or null when the body is well-formed. The caller stores `name` trimmed. */
/** `setExists` answers whether a `serverSetId` names a stored server set. */
export function validateCaseCreateBody(
  body: CaseCreateBody,
  setExists: (id: string) => boolean = () => false,
): string | null {
  const { caseId, name, investigator, aiProvider, serverSetId, mainSource, password } = body;
  // A whitespace-only name is as missing as an absent one: it saves a case the list shows blank.
  if (!caseId || !name || (typeof name === "string" && !name.trim())) return "caseId and name are required";
  if (typeof caseId !== "string" || !isValidCaseId(caseId)) {
    return "caseId must use only letters, numbers, dots, dashes, or underscores, and may not contain path traversal";
  }
  if (typeof name !== "string") return "name must be a string";
  if (investigator != null && typeof investigator !== "string") return "investigator must be a string";
  if (aiProvider != null && typeof aiProvider !== "string") return "aiProvider must be a string or null";
  if (serverSetId != null) {
    if (typeof serverSetId !== "string") return "serverSetId must be a string";
    if (!setExists(serverSetId)) return "unknown server set";
  }
  if (!parseMainSourceOverride(mainSource).ok)
    return `mainSource must be one of ${SOURCE_FAMILIES.join(", ")}, "mixed" or blank`;
  if (password != null && password !== "") {
    if (typeof password !== "string") return "password must be a string";
    if (password.length < MIN_CASE_PASSWORD_LENGTH)
      return `password must be at least ${MIN_CASE_PASSWORD_LENGTH} characters`;
  }
  return null;
}

/**
 * The hash to store with a new case, or undefined for none. Hashed before the case is claimed so
 * the case.json is born locked: there is no moment the case is on disk without its password.
 * Call only after validateCaseCreateBody accepted the body.
 */
export async function creationPasswordHash(password: unknown): Promise<CasePasswordHash | undefined> {
  return typeof password === "string" && password !== "" ? hashCasePassword(password) : undefined;
}
