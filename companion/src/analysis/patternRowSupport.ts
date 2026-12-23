// A derived sign-in row is written when the stored sign-ins qualify. A later import can add sign-ins
// that show the episode does not qualify (#4048). The row is KEPT — nothing forensic is deleted
// automatically — and carries a note saying why. The note goes when the episode qualifies again.
//
// The grade is not touched: a case whose forensic floor is High would demote a lowered row out of the
// forensic timeline, which is the deletion this exists to avoid.
//
// The verdict comes from the same detectors that write the rows, run over every stored sign-in of the
// account, so import order and batching do not change it. Pure.

import { ANY_LATER_EVIDENCE_NOTE, appendLayerNote, LATER_EVIDENCE_MARKER } from "./derivedNote.js";
import type { StoredAuthObservation } from "./authObservationStore.js";
import {
  mfaFatigueEpisodes,
  mfaFatigueIdentity,
  isFatiguePrompt,
  MFA_FATIGUE_THRESHOLD,
} from "./mfaFatigue.js";
import { mfaSkipIdentity, mfaSkips } from "./namedLocationMfaSkip.js";
import { namedLocationLookup, type NamedLocationRecord } from "./namedLocations.js";
import {
  isSignInAfterFailuresInput,
  signInAfterFailuresEpisodes,
  signInAfterFailuresIdentity,
  SIGNIN_FAILURE_THRESHOLD,
  type SignInVerdict,
} from "./signInAfterFailures.js";
import { isMfaBlock } from "./signInObservation.js";
import type { ForensicEvent } from "./stateTypes.js";

type Obs = StoredAuthObservation;

const PATTERN_KIND = /^(signin-after-failures|mfa-skip|mfa-fatigue)-([0-9a-f]{16})$/;

export type PatternSupport =
  | { state: "supported"; success?: Obs }
  | { state: "unsupported"; reason: string }
  // The stored sign-ins cannot say: the row is left exactly as it is.
  | { state: "unknown" };

const UNKNOWN: PatternSupport = { state: "unknown" };

const ms = (o: Obs): number => Date.parse(o.timestamp);

/** The records the row cites, and whether every one of them is still stored. */
function citedRecords(row: ForensicEvent, observations: readonly Obs[]): { cited: Obs[]; all: boolean } {
  const refs = row.canonical?.evidence?.rawRecords ?? [];
  const byRecord = new Map<string, Obs>();
  const byLocator = new Map<string, Obs>();
  for (const o of observations) {
    if (o.recordId) byRecord.set(o.recordId, o);
    byLocator.set(`${o.importBatch}:${o.locator}`, o);
  }
  const found = refs.map(
    (r) => (r.recordId ? byRecord.get(r.recordId) : undefined) ?? byLocator.get(r.locator),
  );
  const cited = found.filter((o): o is Obs => !!o);
  return { cited, all: refs.length > 0 && cited.length === refs.length };
}

const failures = (n: number): string =>
  `${n} of the failed sign-ins it counted still count${n === 1 ? "s" : ""}`;

function takeoverReason(verdict: SignInVerdict, cited: readonly Obs[], success: Obs): string | undefined {
  if (verdict.why === "own-address")
    return `the account had already signed in successfully from this address with the same client at ${verdict.at}, before the failures`;
  if (verdict.why === "reported")
    return `an earlier successful sign-in at ${verdict.at} already reports these failures`;
  // Only when something the row counted has really been explained away since.
  const others = cited.filter((o) => o !== success);
  const failed = others.filter((o) => o.outcome === "failed" && !isMfaBlock(o)).length;
  const blocked = others.some(isMfaBlock);
  if (verdict.counting >= failed && !blocked) return undefined;
  const elsewhere = "the same address and client, or the same sign-in session, as another successful sign-in";
  if (!failed) return `the MFA block it counted came from ${elsewhere}`;
  return (
    `only ${failures(verdict.counting)} (${SIGNIN_FAILURE_THRESHOLD} needed)` +
    `${blocked ? ", and no MFA block does" : ""}; the others came from ${elsewhere}`
  );
}

function takeoverSupport(
  identity: string,
  observations: readonly Obs[],
  cited: Obs[],
  all: boolean,
): PatternSupport {
  const quiet = new Map<Obs, SignInVerdict>();
  const episodes = signInAfterFailuresEpisodes(observations.filter(isSignInAfterFailuresInput), (s, v) =>
    quiet.set(s, v),
  );
  const episode = episodes.find((e) => e.identity === identity);
  if (episode) return { state: "supported", success: episode.success };
  if (!all) return UNKNOWN;
  for (const s of cited.filter((o) => signInAfterFailuresIdentity(o) === identity)) {
    const verdict = quiet.get(s);
    const reason = verdict && takeoverReason(verdict, cited, s);
    if (reason) return { state: "unsupported", reason };
  }
  return UNKNOWN;
}

function fatigueSupport(
  identity: string,
  observations: readonly Obs[],
  cited: Obs[],
  all: boolean,
): PatternSupport {
  const own = observations.filter((o) => o.importer === "m365");
  const episode = mfaFatigueEpisodes(own).find((e) => e.identity === identity);
  if (episode) return { state: "supported", success: episode.success };
  const success = cited.find((o) => o.outcome === "success" && mfaFatigueIdentity(o) === identity);
  if (!all || !success) return UNKNOWN;
  const prompts = cited.filter(isFatiguePrompt);
  const first = Math.min(...prompts.map(ms));
  // The latest success between the first counted prompt and this one resets the count.
  const between = own
    .filter((o) => o.outcome === "success" && o.hostOrTenant === success.hostOrTenant)
    .filter((o) => ms(o) > first && ms(o) < ms(success))
    .sort((a, b) => ms(b) - ms(a))[0];
  if (!between) return UNKNOWN;
  const left = prompts.filter((p) => ms(p) > ms(between)).length;
  return {
    state: "unsupported",
    reason:
      `a successful sign-in at ${between.timestamp} falls between the MFA prompts and this sign-in, ` +
      `leaving ${left} of the prompts it counted (${MFA_FATIGUE_THRESHOLD} needed)`,
  };
}

function skipReason(
  block: Obs,
  success: Obs,
  own: readonly Obs[],
  ledger: readonly NamedLocationRecord[],
): string | undefined {
  const lookup = namedLocationLookup(ledger);
  const at = lookup(success.sourceIp, success.timestamp);
  const trusted = at.find((h) => h.trusted);
  // Only when the ledger still knows the location: an entry it no longer holds proves nothing.
  if (!trusted) return at.length ? `${at[0].name} was not a trusted location at that time` : undefined;
  if (lookup(block.sourceIp, success.timestamp).some((h) => h.key === trusted.key))
    return `the MFA block came from inside the trusted location`;
  const between = own.filter(
    (o) =>
      o.hostOrTenant === success.hostOrTenant &&
      o.outcome === "success" &&
      ms(o) >= ms(block) &&
      o !== success,
  );
  const before = between.filter((o) => ms(o) <= ms(success));
  const completed = before.find((o) => o.mfaDetail === "approved" && o.sourceIp === block.sourceIp);
  if (completed)
    return `MFA was completed from the blocked address at ${completed.timestamp}, after the block`;
  const earlier = before.find((o) =>
    lookup(o.sourceIp, success.timestamp).some((h) => h.key === trusted.key),
  );
  return earlier
    ? `an earlier sign-in at ${earlier.timestamp} from the trusted location already accounts for that block`
    : undefined;
}

function skipSupport(
  identity: string,
  observations: readonly Obs[],
  cited: Obs[],
  all: boolean,
  ledger: readonly NamedLocationRecord[],
): PatternSupport {
  const own = observations.filter((o) => o.importer === "m365");
  const skip = mfaSkips(own, ledger).find((s) => mfaSkipIdentity(s.success) === identity);
  if (skip) return { state: "supported", success: skip.success };
  const success = cited.find((o) => o.outcome === "success" && mfaSkipIdentity(o) === identity);
  const block = cited.find(isMfaBlock);
  if (!all || !success || !block) return UNKNOWN;
  const reason = skipReason(block, success, own, ledger);
  return reason ? { state: "unsupported", reason } : UNKNOWN;
}

/** Whether the account's stored sign-ins still support this derived row. */
export function patternRowSupport(
  row: ForensicEvent,
  observations: readonly Obs[],
  ledger: readonly NamedLocationRecord[],
): PatternSupport {
  const [, kind, identity] = PATTERN_KIND.exec(row.id) ?? [];
  if (!kind) return UNKNOWN;
  const { cited, all } = citedRecords(row, observations);
  if (kind === "mfa-fatigue") return fatigueSupport(identity, observations, cited, all);
  if (kind === "mfa-skip") return skipSupport(identity, observations, cited, all, ledger);
  return takeoverSupport(identity, observations, cited, all);
}

/** The row without the note. */
export function withoutSupportNote(row: ForensicEvent): ForensicEvent {
  const description = row.description.replace(ANY_LATER_EVIDENCE_NOTE, "");
  return description === row.description ? row : { ...row, description };
}

/** The row as this verdict wants it; the same object when it already reads so. */
export function withSupport(row: ForensicEvent, support: PatternSupport): ForensicEvent {
  if (support.state === "unknown") return row;
  const bare = withoutSupportNote(row);
  if (support.state === "supported") return bare;
  const description = appendLayerNote(
    bare.description,
    LATER_EVIDENCE_MARKER,
    `no longer supported — ${support.reason}`,
  );
  return description === row.description ? row : { ...row, description };
}
