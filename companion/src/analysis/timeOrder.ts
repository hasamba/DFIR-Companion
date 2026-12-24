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
/** One ISO UTC form of one length: its text order is its time order, and no date has to be parsed. */
const sameForm = (a: string, b: string): boolean =>
  a.length === b.length && a[10] === "T" && b[10] === "T" && a.endsWith("Z") && b.endsWith("Z");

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
    if (best === undefined) best = time;
    else if (sameForm(time, best)) best = byText(time, best) * sign < 0 ? time : best;
    else {
      const notATime = Number(Number.isNaN(momentOf(time))) - Number(Number.isNaN(momentOf(best)));
      const order = notATime || compareTimes(time, best) * sign || byText(time, best);
      if (order < 0) best = time;
    }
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
