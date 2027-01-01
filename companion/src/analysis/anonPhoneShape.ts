// The "+" phone number shapes of the anonymizer, shared by every reader that looks for one (#4435).

// A group that is the start of a time or a date is not part of the number; after a space or a dash,
// nor is the start of an IPv4 address. Dots between groups are a way to write a number
// (`+33.1.23.45.67.89`).
const NOT_WHEN = String.raw`(?!(?:[01]?\d|2[0-3]):\d\d|(?:19|20)\d\d[-/]\d\d[-/]|\d{1,2}[-/]\d{1,2}[-/](?:19|20)\d\d)`;
const NOT_QUAD = String.raw`(?!\d{1,3}\.\d{1,3}\.\d)`;
// An area code, one "/", the number (`+49 30/5550100`, #4441). Not a year, the start of an IPv4, or a
// run that goes on as a path or a date.
const AREA_SLASH = String.raw`\d{1,5}\/(?!(?:19|20)\d\d(?!\d))${NOT_QUAD}\d{3,}(?![\d/])`;
// The same with a space on both sides (`+49 30 / 5550100`): five digits, so a count (`100 / 300`) is not read.
const AREA_SPACED_SLASH = String.raw`\d{1,5} \/ ${NOT_QUAD}\d{5,}(?![\d/])`;

/**
 * The number body after a plus. `sep` is what may stand between groups, and `spaceOrDash` the part of
 * it that may not lead into an IPv4 address; `area` is an area code with its slash.
 */
function body(sep: string, spaceOrDash: string, area = AREA_SLASH): string {
  const gap = String.raw`${spaceOrDash}${NOT_QUAD}`;
  // North America (country code 1): only 3-3-4, so a column of numbers after "+1" is not read.
  // Digits glued after a number are taken with it (here and below): a token followed by a digit would
  // not restore.
  const nanp = String.raw`1(?:${sep}?\(\d{3}\)|${sep}\d{3})${sep}?\d{3}${sep}?\d{4,}`;
  // Any other country code: one to three digits, never starting 0 (a time zone, `+0200`), then a
  // separator or an area code in parentheses (`(0)`, `(495)`), then groups of digits. A later group
  // after a space is checked so that a following time, date or address is left out. A dotted quad
  // (`+203.0.113.77`) is an address.
  const intl = String.raw`(?!\d{1,3}(?:\.\d{1,3}){3}(?![.\d]))[2-9]\d{0,2}(?:${sep}?\(\d{1,4}\)${sep}?|\.|${gap})${NOT_WHEN}(?:${area}|\d+)(?:(?:${gap}|\.)${NOT_WHEN}\d{2,}){0,4}`;
  return String.raw`(?:${nanp}|${intl}|\d{7,15}\b)`;
}

/** What follows a literal "+": a number written with separators, or 7-15 contiguous digits. */
export const PLUS_NUMBER = body("[ .-]", "[ -]", `${AREA_SLASH}|${AREA_SPACED_SLASH}`);
// A query string writes a space as "+" (`phone=+44+20+7946+0958`, #4441). "+" also joins search words,
// so only right after "=", and only when a "+" follows the first digits (`=+44(0)20 7946 0958` is read
// as written).
const QUERY_NUMBER = String.raw`(?<==\+)(?=[\d().-]{1,24}\+)${body("[+.-]", "[+-]")}`;
// "%2B" is an encoded "+" (#4441). A URL holds no plain space, and in a web log one starts the next
// column, so the groups are joined only by "%20", "+", "-" or ".".
const ENCODED_NUMBER = String.raw`%2[Bb]${body("(?:%20|[+.-])", "(?:%20|[+-])")}`;

/** A number with its opener: "+" (as written or as a query space) or "%2B". */
export const OPENED_NUMBER = String.raw`(?:\+(?:${QUERY_NUMBER}|${PLUS_NUMBER})|${ENCODED_NUMBER})`;
/**
 * The opener does not continue a word (module+offset, a SemVer build). A "%2B" may also follow a
 * percent escape (`call%20%2B44…`).
 */
export const OPENS_NUMBER = String.raw`(?:(?<![A-Za-z0-9._-])|(?<=%[0-9A-Fa-f]{2})(?=%2[Bb]))`;

const OPENER = /^(?:\+|%2B)/i;
const SEPARATED = /[ .()+/-]|%20/;
const MIN_DIGITS = 8;
// "+" read as a space joins search words too (`=+20+30+40+50`), so that form needs a full number.
const MIN_QUERY_DIGITS = 10;
const MAX_DIGITS = 15;
// "+12.123456" is a signed decimal (a `dmesg` time delta), not a number: with one dot and nothing else
// it needs ten digits, as the registry form `+44.2079460958` has.
const ONE_DOT = /^\d+\.\d+$/;
const MIN_ONE_DOT_DIGITS = 10;
// A short last group can be a column after the number (an event ID, a port). A longer one is not
// dropped: it may be the number's own last digits with something glued to them.
const LAST_SHORT_GROUP = /(?:%20|[ .+-])\d{1,5}$/;
// The digits of an encoded space or plus are not the number's.
const digitCount = (s: string) => s.replace(/%2[0B]/gi, "").replace(/\D/g, "").length;

/**
 * A match of OPENED_NUMBER, or of the Israeli and North American patterns, handed to `mint`. A
 * separated number after a plus needs eight digits; past fifteen its last short groups stay in the text.
 */
export function mintPlusNumber(mint: (m: string) => string): (m: string) => string {
  return (m) => {
    const opener = OPENER.exec(m)?.[0];
    if (!opener) return mint(m);
    const digits = m.slice(opener.length);
    if (!SEPARATED.test(digits)) return mint(m);
    if (ONE_DOT.test(digits) && digitCount(m) < MIN_ONE_DOT_DIGITS) return m;
    const min = opener === "+" && digits.includes("+") ? MIN_QUERY_DIGITS : MIN_DIGITS;
    let number = m;
    while (digitCount(number) > MAX_DIGITS && LAST_SHORT_GROUP.test(number))
      number = number.replace(LAST_SHORT_GROUP, "");
    return digitCount(number) < min ? m : mint(number) + m.slice(number.length);
  };
}
