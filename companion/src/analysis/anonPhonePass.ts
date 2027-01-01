import { mintPlusNumber, PLUS_NUMBER } from "./anonPhoneShape.js";
import { BEFORE_PHONE, E164, PHONE_IL, PHONE_NANP } from "./anonPiiPatterns.js";

// The anonymizer's phone pass, moved out of anonymize.ts to keep it under its size limit.
//
// #3079: with the USER category off a learned username stays in clear, and E164.glued refuses a "+"
// right after a letter (that guard keeps module+offset, `kernel32.dll+1245184`, in clear), so a phone
// glued to the name (`<name>+<number>`) went out in clear too. A "+<number>" is read as a phone when
// the WHOLE identifier run before it is a learned name: never a suffix of a longer word, so
// `x<name>+…` and `<name>.dll+…` keep the old reading.

const NAME_GLUED = new RegExp(String.raw`(?<=[A-Za-z0-9_.-])\+${PLUS_NUMBER}`, "g");
const NAME_CHAR = /[A-Za-z0-9_.-]/;

/** Each "+<number>" glued right after a learned name (`names`, lowercased), minted with `mint`. */
function phonesAfterNames(text: string, names: ReadonlySet<string>, mint: (m: string) => string): string {
  if (names.size === 0) return text;
  let start = 0; // the run before a match never reaches back past the end of the last match
  return text.replace(NAME_GLUED, (m, at: number) => {
    let from = at;
    while (from > start && NAME_CHAR.test(text[from - 1])) from--;
    const hit = names.has(text.slice(from, at).toLowerCase());
    start = at + m.length;
    return hit ? mint(m) : m;
  });
}

/**
 * The phone pass: E.164, Israeli and NANP numbers. `glued` (the main pass): a number may follow a
 * token or a learned name (`names`); off, the value passes over a profile name keep the plain readings.
 */
export function replacePhones(
  text: string,
  mintNumber: (m: string) => string,
  glued: boolean,
  names: ReadonlySet<string>,
): string {
  const mint = mintPlusNumber(mintNumber); // a separated number needs eight digits (#4435)
  if (!glued) return text.replace(E164.plain, mint).replace(PHONE_IL, mint).replace(PHONE_NANP, mint);
  const named = phonesAfterNames(text.replace(E164.glued, mint), names, mint);
  const out = named.replace(BEFORE_PHONE.il, mint).replace(BEFORE_PHONE.nanp, mint);
  return out.replace(E164.glued, mint); // again: a number glued after a phone token (review)
}

// A "." right after the country code: a dot later in a match may be the start of what follows.
const DOTTED = /^(?:\+|%2[Bb])\d{1,3}\./;

/**
 * The "+CC." numbers, read before the address passes: `+33.1.23.45.67.89` starts like an IPv4,
 * and the address token would leave the "+" and the last groups to no reader (#4435).
 */
export function replaceDottedPlusPhones(text: string, mint: (m: string) => string): string {
  const read = mintPlusNumber(mint);
  return text.replace(E164.glued, (m) => (DOTTED.test(m) ? read(m) : m));
}
