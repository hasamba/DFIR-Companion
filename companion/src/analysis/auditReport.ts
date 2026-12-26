// The numbered tables of `aureport`: "1. 04/13/2024 10:00:00 <columns…>". Column meaning varies per
// report (-au/-x/-f/…), so a row is kept whole as an Info evidence event at its own time and any IP is
// scraped out of it. (The rich mapping is for the audit-record format, auditdImport.ts.) Only a refused
// sign-in has a shape of its own, and the grade of the raw record (#4194).
//
// The tool prints its dates as `ausearch -i` does: local, without a zone, in the form of the computer's
// language (#4255). One file can hold both, so the order of day and month is read from all of them.

import { boundedAggKey } from "./aggKey.js";
import { refusedTableSignIn, type AuditRow } from "./auditCallerRows.js";
import { headerDate, orderOfDates, readableTime, unreadDateNote } from "./auditReadable.js";
import { AUDIT_TYPES } from "./auditTypes.js";
import type { DateOrder } from "./m365ExportAdapters.js";
import { addIoc, cleanIp, oneLine, type SiemIoc } from "./siemImport.js";

// Three numbers: a date of a form that is not known still gives a row, and an address does not.
// Exported for the detector (#4274): it must not claim a table whose dates this reader cannot read.
export const AUREPORT_DATE = String.raw`\d{1,4}[./-]\d{1,2}[./-]\d{1,4}`;
const RE_AUREPORT = new RegExp(String.raw`^\s*\d+\.\s+(${AUREPORT_DATE})\s+(\d{2}:\d{2}:\d{2})\s+(.*)$`);
// The first lines of a summary: the oldest and the newest record of the log.
const RE_RANGE = new RegExp(
  String.raw`^Range of time in logs:\s+(${AUREPORT_DATE}) \S+ - (${AUREPORT_DATE}) `,
);
// The audit event's own number, different on every row: the last column, or the first one of the
// event report (`<number> <TYPE> <account> <yes|no>`). Every other number is evidence (#4183).
const RE_AUREPORT_EVENT = /(?<=\s)\d+$|^\d+(?=\s+[A-Z][A-Z0-9_]*\s+\S+\s+(?:yes|no)$)/;
// A refused row of the event report, whose first column after the number is the record type.
const RE_AUREPORT_REFUSED_TYPE = /^\d+ (\w+) \S+ no$/;
const RE_IPV4_G = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;

/** The order of day and month in an audit file, from its dates that can have only one; null when none can. */
export function auditDateOrder(lines: readonly string[]): DateOrder | null {
  const dates = lines.flatMap((line) => {
    const l = line.trim();
    const header = headerDate(l);
    if (header) return [header];
    const row = RE_AUREPORT.exec(l);
    return row ? [row[1]] : (RE_RANGE.exec(l)?.slice(1) ?? []);
  });
  return orderOfDates(dates);
}

/** One numbered row. `timestamp` is "" when the file does not say which day its date is. */
export interface AureportRow {
  timestamp: string;
  body: string;
  date?: string; // as printed, kept when `timestamp` is "" (#4281)
}

export function readAureportRow(line: string, order: DateOrder | null): AureportRow | null {
  const match = RE_AUREPORT.exec(line);
  if (!match) return null;
  const [, date, time, rest] = match;
  const tsMs = readableTime(date, time, "0", order);
  const body = oneLine(rest);
  return tsMs > 0 ? { timestamp: new Date(tsMs).toISOString(), body } : { timestamp: "", body, date };
}

export function mapAureportRow(
  { timestamp, body, date }: AureportRow,
  iocSink: Map<string, SiemIoc>,
): AuditRow {
  for (const ip of body.matchAll(RE_IPV4_G)) {
    const c = cleanIp(ip[0]);
    if (c) addIoc(iocSink, "ip", c);
  }
  const failed = /\bno\b\s*$|\bfailed\b/i.test(body);
  // Only a record type that means it is password guessing: a refused file open is not (#4215).
  const refusedType = RE_AUREPORT_REFUSED_TYPE.exec(body)?.[1] ?? "";
  const isGuessing = AUDIT_TYPES[refusedType]?.mitre?.includes("T1110") ?? false;
  // Behind the prefix, not at the end: the counted-address text of a refused sign-in reads the end.
  const lead = date ? `${unreadDateNote(date)} ` : "";
  const { key = body, ...signIn } = refusedTableSignIn(body, lead) ?? {};
  return {
    timestamp,
    description: `aureport: ${lead}${body}`.slice(0, 600),
    severity: failed ? "Low" : "Info",
    mitre: isGuessing ? ["T1110"] : [],
    aggKey: boundedAggKey(
      `aureport|${date ? `date ${date}|` : ""}${key.replace(RE_AUREPORT_EVENT, "#")}`.toLowerCase(),
    ),
    sources: ["auditd"],
    ...signIn,
  };
}
