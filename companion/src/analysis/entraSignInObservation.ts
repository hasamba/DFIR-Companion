// What one Entra user sign-in contributes to spray and MFA-fatigue detection (#3713): its sign-in
// observation for the store (#2301) and, when it is a credential failure or a success from a real
// IP, its password-spray candidate (#1104). Shared by the Graph sign-in importer (m365Import.ts) and
// the Defender XDR advanced-hunting sign-in importer (mdeHuntingSignIn.ts), so the two can never
// disagree about what a sign-in record means. Also home of the sign-in outcome classification that
// m365Import.ts's mapSignIn grades with. Pure.

import { getCI, getPath, str } from "./siemFieldPick.js";
import { normalizeTime } from "./siemImport.js";
import { isEntraSignIn, readEntraSignIn } from "./ualLogon.js";
import { signInObservation } from "./signInObservation.js";
import type { SprayCandidate } from "./passwordSprayFanout.js";
import type { StoredAuthObservation } from "./authObservationStore.js";

type Row = Record<string, unknown>;

// Codes and meanings from Microsoft's AADSTS reference (learn.microsoft.com/entra/identity-platform
// /reference-error-codes). A code outside this set is still reported as a failure — it just does
// not carry an attack technique.
const CREDENTIAL_FAILURE_CODES = new Set([
  50034, // UserAccountNotFound — the account does not exist (enumeration / spray fan-out)
  50056, // Invalid or null password
  50064, // CredentialAuthenticationError — username/password validation failed
  50126, // InvalidUserNameOrPassword — the wrong-password code
]);

// 50053 is NOT in that set, because Microsoft documents it as two different conditions: IdsLocked
// ("the account is locked because the user tried to sign in too many times with an incorrect user
// ID or password") OR a sign-in blocked because it came from an IP address with malicious activity.
// The first is the strongest single spray signal there is; the second is a risk/policy block that
// says nothing about passwords. Asserting T1110 for both would re-introduce, in the allow-list
// meant to end it, exactly the overstatement this classifier exists to remove. Microsoft's own
// remediation advice is to read the Failure Reason to tell them apart, so that is what decides —
// and an absent or unrecognised reason stays the conservative side of the split.
const LOCKOUT_REASON = /\block(?:ed|out)?\b/i;

// The outcome of one sign-in record, kept separate from severity so a missing, empty or malformed
// status can never take the success path. `Number(x) || 0` used to fold a non-numeric errorCode
// into 0 — the same value a genuine success carries — and an ABSENT status took that path too,
// even though a record reaches this mapper on a risk field alone, with no status at all. Only a
// finite numeric zero is a success now; everything unreadable is `unknown` and says so.
export type SignInOutcome = "success" | "credential-failure" | "other-failure" | "unknown";

export function signInOutcome(
  raw: unknown,
  failureReason: string,
): { outcome: SignInOutcome; code: number | null } {
  if (raw === undefined || raw === null || raw === "") return { outcome: "unknown", code: null };
  const code = Number(raw);
  if (!Number.isFinite(code)) return { outcome: "unknown", code: null };
  if (code === 0) return { outcome: "success", code: 0 };
  const credential =
    CREDENTIAL_FAILURE_CODES.has(code) || (code === 50053 && LOCKOUT_REASON.test(failureReason));
  return { outcome: credential ? "credential-failure" : "other-failure", code };
}

/** The first non-empty of `paths` (dotted paths read nested), as m365Import.ts's pickStr reads it. */
function firstText(rec: Row, paths: readonly string[]): string {
  for (const p of paths) {
    const v = p.includes(".") ? getPath(rec, p) : getCI(rec, p);
    const s = str(Array.isArray(v) ? v.find((x) => x != null && x !== "") : v).trim();
    if (s) return s;
  }
  return "";
}

/** The outcome of a Graph-shaped sign-in record, from its status the way mapSignIn reads it. */
export function signInRecordOutcome(rec: Row): { outcome: SignInOutcome; code: number | null } {
  const failureReason = firstText(rec, ["status.failureReason", "status.additionalDetails"]);
  return signInOutcome(getPath(rec, "status.errorCode") ?? getCI(rec, "errorCode"), failureReason);
}

export interface SignInEvidence {
  observation?: Omit<StoredAuthObservation, "importBatch">;
  sprayCandidate?: SprayCandidate;
}

/**
 * The observation and spray candidate of one Graph-shaped user sign-in record; empty for anything
 * that is not an Entra user sign-in. `locator` points into the upload; `recordId` is the record's
 * cloud identity key, so two records in the same second stay two observations.
 */
export function entraSignInEvidence(rec: Row, locator: string, recordId?: string): SignInEvidence {
  if (!isEntraSignIn(rec)) return {};
  const s = readEntraSignIn(rec);
  const hostOrTenant = s.resourceTenant || s.homeTenant;
  // Only a genuine credential failure counts as a spray attempt — an MFA interruption, a
  // Conditional Access block, an expired password, or an unreadable status is a failure for OTHER
  // reasons and must never inflate a spray count (Codex review, P1).
  const { outcome } = signInRecordOutcome(rec);
  const sprayOutcome = outcome === "credential-failure" ? "failed" : outcome === "success" ? "success" : null;
  // The observation store keeps every sign-in, MFA interruptions included (#2301) — the exclusion
  // above guards the spray count only, and the store's spray reader filters too.
  const observation =
    s.user && hostOrTenant && s.observed
      ? signInObservation({
          rec,
          account: s.user,
          sourceIp: s.ip,
          tenant: hostOrTenant,
          observed: s.observed,
          locator,
          recordId,
          sprayOutcome,
        })
      : undefined;
  const sprayCandidate: SprayCandidate | undefined =
    s.user && s.ip && hostOrTenant && s.observed && sprayOutcome
      ? {
          timestamp: normalizeTime(s.observed),
          account: s.user,
          sourceIp: s.ip,
          hostOrTenant,
          outcome: sprayOutcome,
          locator,
        }
      : undefined;
  return { ...(observation ? { observation } : {}), ...(sprayCandidate ? { sprayCandidate } : {}) };
}
