// The stored-sign-in pattern passes of one M365 or Defender hunting import: MFA fatigue (#2306),
// MFA skipped through a trusted location (#4011) and sign-in after failures (#4010). Shared by the
// whole-file paths (cloudImports.ts) and the streamed path (cloudStreamImport.ts). Run AFTER the
// import's sign-in observations were appended to the store.
//
// Each pass reads the store oldest first up to a cap, so a capped read misses the NEWEST sign-ins.
// `cut` names those passes; the import note says so whether or not a row fired (#4018).

import type { ImportContext } from "./importContext.js";
import type { SiemEvent } from "../siemImport.js";
import type { FatigueSpan } from "../mfaFatigue.js";
import { fatigueSpan, mfaFatigueRows } from "./mfaFatigueRows.js";
import { dormantMfaPass } from "./dormantMfaRows.js";
import type { PersonEvidence } from "./personSignInRows.js";
import { mfaSkipRows, type MfaSkipInput } from "./mfaSkipRows.js";
import { signInAfterFailuresRows } from "./signInAfterFailuresRows.js";

export interface SignInPatternInput {
  own: MfaSkipInput["own"];
  /** The named locations this import states. */
  stated: MfaSkipInput["stated"];
  /** A streamed import's evidence-time span; omitted, each pass takes it from `own`. */
  span?: FatigueSpan | null;
  /** What this import put in the person sign-in record. */
  people: PersonEvidence;
}

export interface SignInPatternRows {
  fatigue: SiemEvent[];
  skips: SiemEvent[];
  takeover: SiemEvent[];
  /** Long-unused accounts that registered MFA (dormantMfa.ts). */
  dormant: SiemEvent[];
  dormantNote: string;
  cut: string[];
}

export async function signInPatternRows(
  ctx: ImportContext,
  caseId: string,
  idPrefix: string,
  input: SignInPatternInput,
): Promise<SignInPatternRows> {
  const { own, stated, span } = input;
  const fatigue = await mfaFatigueRows(ctx, caseId, idPrefix, own, span);
  const skips = await mfaSkipRows(ctx, caseId, idPrefix, {
    own,
    stated,
    span: span === undefined ? fatigueSpan(own) : span,
  });
  const takeover = await signInAfterFailuresRows(ctx, caseId, idPrefix, own, span);
  const cut = [
    ...(fatigue.truncated ? ["MFA-fatigue"] : []),
    ...(skips.truncated ? ["MFA-skip"] : []),
    ...(takeover.truncated ? ["sign-in-after-failures"] : []),
  ];
  const dormant = await dormantMfaPass(ctx, caseId, input.people);
  return {
    fatigue: fatigue.events,
    skips: skips.events,
    takeover: takeover.events,
    dormant: dormant.events,
    dormantNote: dormant.note,
    cut,
  };
}
