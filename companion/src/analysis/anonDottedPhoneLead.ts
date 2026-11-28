import type { AnonTokenCategory } from "./anonymize.js";
import { GLUED_LAST, cutGluedLast } from "./anonGluedMidRun.js";
import { DOTTED_PHONE_HEAD } from "./anonPhoneHead.js";

/**
 * A saved dotted phone value after a short dotted lead (#3089): "1.100." + the token of "100.555.0100"
 * in "ff02::1.100.100.555.0100". The lead and the phone value's first number make only three numbers,
 * so the seeded split (splitPhoneLead) gave up and the lead went in clear. A call without saved values
 * reads the run's first four numbers as a glued IPv4 ("1.100.100.555", #3058) and masks the whole run.
 * The seeded call now reads it the same way: the run is one token, forced and never saved, under the
 * category of that reading, and the glued pair is still minted (saved, as a fresh call saves it).
 */

/** What the step needs from the tail joiner. */
export interface DottedLeadMinter {
  readonly ipv4Category: (ip: string) => AnonTokenCategory | null;
  readonly suppressed: ReadonlySet<string>;
  readonly assign: (cat: AnonTokenCategory, value: string) => string;
  /** The run's token, forced and never saved, with the addresses the IPv4 pass reads in it minted. */
  readonly whole: (cat: AnonTokenCategory, run: string) => string;
}

/** The token of `lead` + the saved dotted phone `value` read as one run, or null to leave it as is. */
export function dottedPhoneLead(lead: string, value: string, d: DottedLeadMinter): string | null {
  if (!DOTTED_PHONE_HEAD.test(value)) return null;
  const run = lead + value;
  const parts = run.split(".");
  const last = parts[3] ?? "";
  const glued = GLUED_LAST.test(last);
  if (parts.length < 5 || parts.slice(0, 3).some((p) => p.length > 3) || (!glued && last.length > 3))
    return null;
  const ip = `${parts.slice(0, 3).join(".")}.${glued ? cutGluedLast(last) : last}`;
  const cat = d.ipv4Category(ip);
  if (!cat || d.suppressed.has(ip)) return null;
  if (glued) d.assign(cat, parts.slice(0, 4).join("."));
  return d.whole(cat, run);
}
