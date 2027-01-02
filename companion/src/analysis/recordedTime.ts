// The one place a forensic event's time is settled, on its way into the timeline (deltaSchema). An
// importer hands over what the record wrote; what is stored is a time, or nothing. Text that is not a
// time was stored as one, and sorted, filtered and correlated as if it were (#3783).

import { MONTHS, parseBsdTime } from "./bsdTime.js";
import { tagNaiveAsUtc } from "./naiveTimestamp.js";

export interface RecordedTime {
  time: string;
  /** The record wrote no year; the current one was assumed (the shared yearless rule). */
  yearInferred?: true;
  /** The text that could not be read as a time, to keep in view. */
  unread?: string;
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}/;
// A date and clock with a word that already means UTC: "Z", "UTC", "GMT", Go's "+0000 UTC".
const UTC_WORD = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?:Z| ?(?:UTC|GMT)| \+0000 UTC)$/;
const APACHE = /^\[?(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}:\d{2}:\d{2})(?: ([+-]\d{4}))?\]?$/;
const COMPACT = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;
const YEAR_FIRST = /^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)$/;
// "18/12/2026 14:00": a time, but day or month first cannot be told, so it stays as written (#3750).
const DAY_OR_MONTH_FIRST = /^\d{1,2}[./-]\d{1,2}[./-]\d{4}(?!\d)/;
// A month by name, a four-digit year and a clock: ctime, RFC 1123 and their relatives.
const NAMED_MONTH = /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\b/;
const CLOCK_AND_YEAR = [/\d{1,2}:\d{2}/, /(?<![\d:])(?:19|20)\d{2}(?![\d:])/];
const STATES_ZONE = /(?:\d:\d\d(?:\.\d+)? ?[+-]\d{2}:?\d{2}|[ ](?:UTC|GMT))(?:[ ]\d{4})?$/;
const LONGEST_TIME = 64;

const iso = (ms: number, raw: string): RecordedTime =>
  Number.isNaN(ms) ? { time: "", unread: raw } : { time: new Date(ms).toISOString() };

export function readRecordedTime(raw: string): RecordedTime {
  const s = raw.trim();
  if (!s) return { time: "" };
  if (ISO_DATE.test(s)) {
    const worded = UTC_WORD.exec(s);
    const t = worded ? `${worded[1]}T${worded[2]}Z` : tagNaiveAsUtc(s);
    return Number.isNaN(Date.parse(t)) ? { time: "", unread: s } : { time: t };
  }
  if (s.length > LONGEST_TIME) return { time: "", unread: s };
  const yearless = parseBsdTime(s, new Date().getUTCFullYear());
  if (yearless) return { time: yearless, yearInferred: true };
  const apache = APACHE.exec(s);
  if (apache && MONTHS[apache[2]]) {
    const [, d, month, y, clock, zone] = apache;
    return iso(Date.parse(`${y}-${MONTHS[month]}-${d}T${clock}${zone ?? "Z"}`), s);
  }
  const compact = COMPACT.exec(s);
  if (compact) {
    const [, y, mo, d, h, mi, sec] = compact;
    return iso(Date.parse(`${y}-${mo}-${d}T${h}:${mi}:${sec}Z`), s);
  }
  const yearFirst = YEAR_FIRST.exec(s);
  if (yearFirst)
    return iso(Date.parse(`${yearFirst[1]}-${yearFirst[2]}-${yearFirst[3]}T${yearFirst[4]}Z`), s);
  if (DAY_OR_MONTH_FIRST.test(s)) return { time: s };
  if (NAMED_MONTH.test(s) && CLOCK_AND_YEAR.every((re) => re.test(s)))
    return iso(Date.parse(STATES_ZONE.test(s) ? s : `${s} UTC`), s);
  return { time: "", unread: s };
}

const SHOWN_CHARS = 64;

interface TimedRow {
  timestamp: string;
  endTimestamp?: string;
  description: string;
  yearInferred?: boolean;
}

/** An event with its times settled. Text that was not a time stays in view, in the description. */
export function settleEventTimes<T extends TimedRow>(event: T): T {
  const start = readRecordedTime(event.timestamp);
  const end = event.endTimestamp === undefined ? undefined : readRecordedTime(event.endTimestamp);
  const unread = start.unread ?? end?.unread;
  return {
    ...event,
    timestamp: start.time,
    ...(end ? { endTimestamp: end.time || undefined } : {}),
    ...(start.yearInferred ? { yearInferred: true } : {}),
    ...(unread
      ? {
          description: `${event.description} (time as written: ${unread.replace(/\s+/g, " ").slice(0, SHOWN_CHARS)})`,
        }
      : {}),
  };
}
