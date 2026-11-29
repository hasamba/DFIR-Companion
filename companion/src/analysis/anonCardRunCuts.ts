import { isCardNumber } from "./anonPiiPatterns.js";

// The places a bare digit run glued before a dotted triple (`<digits>.<b>.<c>.<d>`) could split into a
// card and an address (#3072, #3092): the address's first octet is the run's last one to three digits.
// The glued-pair passes (anonGluedPairs.ts) decide what each set of cuts means.

/** One split: the card part and the address part. */
export interface RunCut {
  readonly c: string;
  readonly a: string;
}

const OCTET = /^(?:0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])$/;
const validV4 = (ip: string) => ip.split(".").every((p) => Number(p) <= 255);

/**
 * Each split of `digits` + "." + `tail` whose card part is 13-19 digits and passes the issuer + Luhn
 * check and whose address is valid, the longest card first.
 */
export function runCuts(digits: string, tail: string): RunCut[] {
  const cuts: RunCut[] = [];
  for (let k = 1; k <= 3; k++) {
    const [c, first] = [digits.slice(0, -k), digits.slice(-k)];
    const a = `${first}.${tail}`;
    if (c.length >= 13 && c.length <= 19 && isCardNumber(c) && OCTET.test(first) && validV4(a))
      cuts.push({ c, a });
  }
  return cuts;
}

/** True when CARD_RE reads the whole digit run as one card. */
export function wholeRunIsCard(digits: string): boolean {
  return digits.length <= 19 && isCardNumber(digits);
}

/**
 * What a run with no internal split means (#3092), or null to leave it. `maskable`: whether an address is
 * masked on this call; `masked`: whether this is the pass for masked addresses. When a card cut before a
 * masked (public) address is not the only reading (another cut also reads, or CARD_RE reads the whole
 * run), the whole run is one card: a cut at the wrong digit put card digits in the address, or left the
 * address's tail in clear. Before an address left in clear, two cuts that both read take the longest card,
 * so no card digit goes into the address shown. One cut alone before a public address stays as #3062 had it.
 */
export function ambiguousRun(
  cuts: readonly RunCut[],
  digits: string,
  maskable: (ip: string) => boolean,
  masked: boolean,
): "whole" | RunCut | null {
  const shown = cuts.filter((x) => !maskable(x.a));
  if (masked)
    return shown.length < cuts.length && (cuts.length > 1 || wholeRunIsCard(digits)) ? "whole" : null;
  return cuts.length > 1 && shown.length === cuts.length ? cuts[0] : null;
}
