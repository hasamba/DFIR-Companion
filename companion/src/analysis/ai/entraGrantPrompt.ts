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
// longer fit — the qualifiers; the rest is head + " … " + a tail long enough for the longest subject
// phrase. Nothing is located from the front, so a name an attacker chose (an initiator called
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
 * The tail a grant row keeps: the longest subject phrase — "to service principal " + a 60-char
 * label + " (PIM activation)", or "for " + 60 + " (admin consent, for one user xxxxxxxx…)" — with room.
 */
export const ENTRA_GRANT_TAIL_MIN = 110;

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
  const floor = headMin + ellipsis.length + ENTRA_GRANT_TAIL_MIN;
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
