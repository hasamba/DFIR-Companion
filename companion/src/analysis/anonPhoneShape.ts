// The "+" phone number shapes of the anonymizer, shared by every reader that looks for one (#4435).

const SEP = String.raw`[ .-]`;
// A group that is the start of a time or a date is not part of the number; after a space or a dash,
// nor is the start of an IPv4 address. Dots between groups are a way to write a number
// (`+33.1.23.45.67.89`).
const NOT_WHEN = String.raw`(?!(?:[01]?\d|2[0-3]):\d\d|(?:19|20)\d\d[-/]\d\d[-/]|\d{1,2}[-/]\d{1,2}[-/](?:19|20)\d\d)`;
const SPACE_OR_DASH = String.raw`[ -](?!\d{1,3}\.\d{1,3}\.\d)`;
// North America (country code 1): only 3-3-4, so a column of numbers after "+1" is not read.
// Digits glued after a number are taken with it (here and below): a token followed by a digit would
// not restore.
const NANP = String.raw`1(?:${SEP}?\(\d{3}\)|${SEP}\d{3})${SEP}?\d{3}${SEP}?\d{4,}`;
// Any other country code: one to three digits, never starting 0 (a time zone, `+0200`), then a
// separator or an area code in parentheses (`(0)`, `(495)`), then groups of digits. A later group
// after a space is checked so that a following time, date or address is left out. A dotted quad
// (`+203.0.113.77`) is an address.
const INTL = String.raw`(?!\d{1,3}(?:\.\d{1,3}){3}(?![.\d]))[2-9]\d{0,2}(?:${SEP}?\(\d{1,4}\)${SEP}?|\.|${SPACE_OR_DASH})${NOT_WHEN}\d+(?:(?:${SPACE_OR_DASH}|\.)${NOT_WHEN}\d{2,}){0,4}`;

/** What follows the "+": a number written with separators, or 7-15 contiguous digits. */
export const PLUS_NUMBER = String.raw`(?:${NANP}|${INTL}|\d{7,15}\b)`;

const SEPARATED = /[ .()-]/;
const MIN_DIGITS = 8;
const MAX_DIGITS = 15;
// "+12.123456" is a signed decimal (a `dmesg` time delta), not a number: with one dot and nothing else
// it needs ten digits, as the registry form `+44.2079460958` has.
const ONE_DOT = /^\+\d+\.\d+$/;
const MIN_ONE_DOT_DIGITS = 10;
// A short last group can be a column after the number (an event ID, a port). A longer one is not
// dropped: it may be the number's own last digits with something glued to them.
const LAST_SHORT_GROUP = /[ .-]\d{1,5}$/;
const digitCount = (s: string) => s.replace(/\D/g, "").length;

/**
 * A match of PLUS_NUMBER, or of the Israeli and North American patterns, handed to `mint`. A
 * separated "+" number needs eight digits; past fifteen its last short groups stay in the text.
 */
export function mintPlusNumber(mint: (m: string) => string): (m: string) => string {
  return (m) => {
    if (!m.startsWith("+") || !SEPARATED.test(m)) return mint(m);
    if (ONE_DOT.test(m) && digitCount(m) < MIN_ONE_DOT_DIGITS) return m;
    let number = m;
    while (digitCount(number) > MAX_DIGITS && LAST_SHORT_GROUP.test(number))
      number = number.replace(LAST_SHORT_GROUP, "");
    return digitCount(number) < MIN_DIGITS ? m : mint(number) + m.slice(number.length);
  };
}
