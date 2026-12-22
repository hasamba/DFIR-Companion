// One UAL STS logon (UserLoggedIn / UserLoginFailed) as the sign-in observation store keeps it
// (#4010), so a success exported only through the Unified Audit Log is correlated with the failures
// before it, the same way an Entra sign-in is. Stored as importer "m365-ual": it is often a second
// copy of an Entra record, so the spray and MFA-fatigue counts never read it. Pure.

import { createHash } from "node:crypto";
import { getCI, normalizeTime, str } from "./siemImport.js";
import { isUalLogon, readUalLogon, shownUserAgent, type UalLogon } from "./ualLogon.js";
import { isExportCsvLocalTime } from "./m365ExportAdapters.js";
import type { AuthObservationOutcome, StoredAuthObservation } from "./authObservationStore.js";

type Row = Record<string, unknown>;

export const UAL_SIGN_IN_IMPORTER = "m365-ual";

// AADSTS codes, as signInObservation.ts / signInEvidence.ts read them on the Entra shape.
const CREDENTIAL_CODES = new Set([50034, 50053, 50056, 50064, 50126]);
const MFA_CODES = new Set([50074, 50076, 50079, 50158, 500121]);
// The UAL's own words for the same two, for a record that names no ErrorNumber.
const CREDENTIAL_ERRORS = /InvalidUserNameOrPassword|UserAccountNotFound|IdsLocked/i;
const MFA_ERRORS = /UserStrongAuth\w*(Required|Interrupt)/i;

/** The result code and outcome of one logon; "" code when the record names none. */
function outcomeOf(l: UalLogon): { code: string; outcome: AuthObservationOutcome } {
  if (l.established) return { code: "0", outcome: "success" };
  const n = Number(l.errorNumber) || 0;
  if (MFA_CODES.has(n) || MFA_ERRORS.test(l.logonError))
    return { code: n ? String(n) : "50076", outcome: "interrupted" };
  if (CREDENTIAL_CODES.has(n) || CREDENTIAL_ERRORS.test(l.logonError))
    return { code: n ? String(n) : "", outcome: "failed" };
  return { code: n ? String(n) : "", outcome: "other" };
}

/** The stored observation of a UAL logon record, or undefined for any other or undated record. */
export function ualSignInObservation(
  rec: Row,
  locator: string,
  recordId?: string,
): Omit<StoredAuthObservation, "importBatch"> | undefined {
  if (!isUalLogon(rec)) return undefined;
  const l = readUalLogon(rec);
  const observed = l.observed || str(getCI(rec, "CreationDate") ?? getCI(rec, "TimeGenerated")).trim();
  if (!l.user || !l.tenant || !observed || isExportCsvLocalTime(observed)) return undefined;
  const timestamp = normalizeTime(observed);
  if (!Number.isFinite(Date.parse(timestamp))) return undefined;
  const { code, outcome } = outcomeOf(l);
  const userAgent = shownUserAgent(l.userAgent);
  // Always its own identity: the spray key alone could collide with the Entra copy of this sign-in.
  const identity =
    recordId ??
    `ual|${l.recordId || createHash("sha256").update(`${l.user}|${l.ip}|${timestamp}|${code}`).digest("hex")}`;
  return {
    timestamp,
    account: l.user,
    sourceIp: l.ip,
    hostOrTenant: l.tenant.toLowerCase(),
    outcome,
    locator,
    importer: UAL_SIGN_IN_IMPORTER,
    interactive: true, // the UAL does not say; a logon record is read as interactive
    recordId: identity,
    ...(code ? { resultCode: code } : {}),
    ...(userAgent ? { userAgent } : {}),
    ...(l.session ? { sessionId: l.session } : {}),
  };
}
