// The prompt shortening of an Entra grant row (#3706) — who received the grant survives.
//
// A grant row reads `[Sigma: <title> - ]Entra audit: <op> by <who> from <ip> <posture> <object>
// [<capability words>] [<[outcome]>][ — <qualifiers>]`, and the object slot ends with the subject:
// the member of a role, the owner's application, the client of a permission. The generic prompt cut
// keeps a 40-char tail, so a Sigma head plus the Entra head put the head cut inside the target UPN,
// the #3151 rule dropped it whole, and the model read "to user …" on a Global Administrator grant.
//
// So a grant row over budget is cut from the END, where every part is curated text this importer
// wrote: the qualifier section (exact strings), the `[outcome]` marker and the capability phrase.
// What is left ends with the subject. It loses the capability words first, then — only when they no
// longer fit — the qualifiers; the rest is head + " … " + a tail long enough for the grant clause
// (verb, role or owner, subject), sized from the last grant verb. Nothing is located from the front, so a name an attacker chose (an initiator called
// "x assigns directory role … to user decoy") cannot move the kept span.

import { ENTRA_GRANT_QUALIFIERS } from "../entraAppChange.js";
import { CAPABILITY_PHRASES } from "../entraCapabilities.js";

const ENTRA_HEAD = "Entra audit: ";
// A gate only, never a boundary: the posture words of the grant kinds entraAppChange builds.
const GRANT_POSTURE =
  /\b(?:directory role|owner|(?:application|delegated) permission|more scopes? than are shown)\b/;
const escape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const QUALIFIER = `(?:${ENTRA_GRANT_QUALIFIERS.map(escape).join("|")})`;
const QUALIFIERS_RE = new RegExp(` — ${QUALIFIER}(?:; ${QUALIFIER})*$`);
// `[${r.outcome}]` for anything but a success (entraAuditImport).
const OUTCOME_RE = / \[(?:failure|timeout|unknownFutureValue|unknown)\]$/;
// The shortest stored stub of a clipped capability phrase (awsDescription drops a share under 8).
const CLIPPED_MIN = 7;
/**
 * The least tail a grant row keeps: the longest subject phrase — "to service principal " + a 60-char
 * label, or "for " + 60 + " (admin consent, for one user xxxxxxxx…)" — with room.
 */
export const ENTRA_GRANT_TAIL_MIN = 110;
/**
 * The most: the whole grant clause of a role or owner row — "adds owner <60> to service principal
 * <60>", "activates directory role <60> to service principal <60>" — and with the 40-char head
 * floor and " … " still inside the 240-char synthesis budget. #3742: a permission row's clause is
 * its posture (≤ 59 with the outcome word) plus the whole object slot (≤ 150: the permission name,
 * the API, the grantee, the consent words). Less the longest `[outcome]` marker (21) this tail is
 * still 169, so the cut lands in the posture words and the object is always kept whole.
 */
export const ENTRA_GRANT_TAIL_MAX = 190;
// The grant verb that opens the posture (lower case, as the builder writes it). Only a length hint:
// the LAST match sizes the tail, so a decoy earlier in the row (an initiator's name) changes nothing,
// and one inside a later name only shortens the tail to the subject floor.
const POSTURE_VERB =
  /(?:self-grant: )?(?:attempted to )?\b(?:assigns?|activates?|removes?|adds?|grants?|revokes?|grant lists)\b/g;

/** True when `text` is an Entra audit row whose posture is a grant this module shortens. */
export function isEntraGrantRow(text: string): boolean {
  const at = text.indexOf(ENTRA_HEAD);
  return at >= 0 && GRANT_POSTURE.test(text.slice(at + ENTRA_HEAD.length));
}

function cutSuffix(text: string, re: RegExp): [string, string] {
  const m = re.exec(text);
  return m ? [text.slice(0, m.index), m[0]] : [text, ""];
}

/** `text` without a trailing capability phrase (whole, or as awsDescription clipped it). */
function withoutWords(text: string): string {
  for (const phrase of CAPABILITY_PHRASES) {
    if (text.endsWith(` ${phrase}`)) return text.slice(0, -phrase.length - 1);
  }
  if (!text.endsWith("…")) return text;
  for (const phrase of CAPABILITY_PHRASES) {
    for (let k = Math.min(phrase.length - 1, text.length - 2); k >= CLIPPED_MIN; k--) {
      const stub = ` ${phrase.slice(0, k)}…`;
      if (text.endsWith(stub)) return text.slice(0, -stub.length);
    }
  }
  return text;
}

/**
 * The tail `core` needs: from the last grant verb to the end, within [TAIL_MIN, TAIL_MAX less the
 * `[outcome]` marker kept after it]. #3723: on a failed row the outcome word sits inside the grant
 * clause, which can then outgrow TAIL_MAX; the marker's room comes off the front of the verb, never
 * off the role or the subject at the end (at most 144 characters).
 */
function tailNeed(core: string, outcome: string): number {
  let last = -1;
  for (const m of core.matchAll(POSTURE_VERB)) last = m.index;
  const need = last >= 0 ? core.length - last : 0;
  return Math.min(ENTRA_GRANT_TAIL_MAX - outcome.length, Math.max(ENTRA_GRANT_TAIL_MIN, need));
}

/**
 * The grant row shortened to about `max` characters with its subject whole, or null when `text`
 * is not an Entra grant row. `cut(text, max, tail)` is the caller's head-and-tail cut. The result
 * can exceed a `max` smaller than the head floor plus ENTRA_GRANT_TAIL_MIN — the subject is the
 * one thing this row must not lose.
 */
export function shortenEntraGrant(
  text: string,
  max: number,
  cut: (text: string, max: number, tail: number) => string,
  headMin: number,
  ellipsis: string,
): string | null {
  if (text.length <= max || !isEntraGrantRow(text)) return null;
  const [rest, qualifiers] = cutSuffix(text, QUALIFIERS_RE);
  const [withWords, outcome] = cutSuffix(rest, OUTCOME_RE);
  const core = withoutWords(withWords);
  const tail = tailNeed(core, outcome);
  const floor = headMin + ellipsis.length + tail;
  for (const suffix of [`${outcome}${qualifiers}`, outcome]) {
    const room = max - suffix.length;
    if (core.length <= room) return `${core}${suffix}`;
    if (room >= floor || suffix === outcome) {
      const budget = Math.max(room, floor);
      return `${cut(core, budget, budget - headMin - ellipsis.length)}${suffix}`;
    }
  }
  return null; // unreachable: the last suffix always returns
}
