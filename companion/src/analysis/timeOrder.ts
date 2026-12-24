import { tagNaiveAsUtc } from "./naiveTimestamp.js";

// Which of two recorded times is first (#4113).
//
// Tools write a time with different precision, and many drop the zeros at its end, so one file holds
// "08:00:00Z", "08:00:00.4Z" and "08:00:00.1234567Z". As text, "." sorts before "Z": the fraction came
// before its own whole second, and an event built from both ended before it started.

const FRACTION = /\.(\d+)/;
const FRACTION_DIGITS = 9; // nanoseconds, the finest any importer reads

const momentOf = (time: string): number => Date.parse(tagNaiveAsUtc(time));
// Date.parse stops at milliseconds, so times in one millisecond are told apart by their own digits.
const fractionOf = (time: string): string => (FRACTION.exec(time)?.[1] ?? "").padEnd(FRACTION_DIGITS, "0");
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

// A real UTC time by its form alone. Days 29 to 31 are left out, since not every month has them; those
// go the long way. Two of one length sort as text in time order, so a large import parses no date.
const PLAIN_UTC =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|1\d|2[0-8])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/;
const sameForm = (a: string, b: string): boolean =>
  a.length === b.length && PLAIN_UTC.test(a) && PLAIN_UTC.test(b);

/**
 * Order two times by the moment they name; 0 when both name the same one. A time with no zone is read
 * as UTC. Text that is not a time comes after every time, in text order.
 */
export function compareTimes(a: string, b: string): number {
  if (a === b) return 0;
  const [ta, tb] = [momentOf(a), momentOf(b)];
  const [va, vb] = [Number.isNaN(ta), Number.isNaN(tb)];
  if (va || vb) return va && vb ? byText(a, b) : va ? 1 : -1;
  return ta - tb || byText(fractionOf(a), fractionOf(b));
}

type Times = ReadonlyArray<string | undefined>;

// `sign` 1 keeps the earliest, -1 the latest. Two spellings of one moment: the lower text, so the
// result never depends on the order the rows came in.
function pick(times: Times, sign: 1 | -1): string | undefined {
  let best: string | undefined;
  for (const time of times) {
    if (!time || time === best) continue;
    if (best === undefined) {
      best = time;
      continue;
    }
    if (sameForm(time, best)) {
      if (byText(time, best) * sign < 0) best = time;
      continue;
    }
    // Text that is not a time loses to a time at both ends.
    const invalid = Number(Number.isNaN(momentOf(time))) - Number(Number.isNaN(momentOf(best)));
    if ((invalid || compareTimes(time, best) * sign || byText(time, best)) < 0) best = time;
  }
  return best;
}

/** The first moment named, in the spelling it was recorded with; undefined when no time is given. */
export function earliestTime(times: Times): string | undefined {
  return pick(times, 1);
}

/** The last moment named. Text that is not a time is kept only when nothing else is given. */
export function latestTime(times: Times): string | undefined {
  return pick(times, -1);
}
