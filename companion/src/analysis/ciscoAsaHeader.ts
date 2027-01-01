// The header in front of an ASA line's `%ASA-` tag: when the firewall says it happened, and which
// firewall (#4433). Read forms, each documented by Cisco or seen in real ASA output:
//
//   May 14 12:05:00 fw01                 classic BSD header, no year
//   May 14 2026 12:05:00 fw01 :          `logging timestamp` with `logging device-id`
//   May 14 2026 12:05:00:                the same without a device id
//   May 14 12:05:00 UTC fw01 :           a UTC / GMT marker
//   2026-05-14T12:05:00Z fw01 :          `logging timestamp rfc5424` (ASA 9.10+)
//
// and any of them behind one relay's own `<time> <host>` header. The ASA's time and host win over the
// relay's; the relay's host stands in only when the ASA names none (RFC 3164 4.3.2: it is the sender).
// A year the ASA did not write is assumed, never borrowed from the relay, which may be a later replay.
// No other time zone is read: without its offset the time would be wrong.

import { isRealUtcTime, parseBsdTime } from "./bsdTime.js";

export interface AsaHeader {
  timestamp: string; // "" when the written date is impossible
  host: string; // "" when the line names none
  yearInferred: boolean; // the year is assumeYear, not read from the line
}

const TIME = String.raw`(?:[A-Za-z]{3}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{2}:\d{2}:\d{2}(?:\s+(?:UTC|GMT)\b)?|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)`;
const PRI = String.raw`(?:<\d+>)?\s*`;
const HEADER_RE = new RegExp(`^${PRI}(?:${TIME}\\s+(\\S+?)\\s+${PRI}(?=${TIME}))?(${TIME})($|[\\s:].*$)`);

const BSD_RE = /^([A-Za-z]{3}\s+\d{1,2})\s+(?:(\d{4})\s+)?(\d{2}:\d{2}:\d{2})/;
const ISO_RE = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:Z|([+-])(\d\d):?(\d\d))?$/;

// Abbreviations that sit where a host would. Never a firewall's name, except in the yearless
// `time host %ASA-` form, which has always read that one word as the host.
const ZONES = new Set(
  "UTC GMT EST EDT CST CDT MST MDT PST PDT WET WEST BST CET CEST EET EEST MSK IST IDT GST PKT ICT HKT SGT AWST JST KST ACST ACDT AEST AEDT NZST NZDT".split(
    " ",
  ),
);

// ISO 8601 with every written part checked first: Date.parse rolls Feb 30 and hour 24 over. No
// offset means UTC (#2003).
function isoTime(text: string): string {
  const m = ISO_RE.exec(text);
  if (!m) return "";
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
  const offsetHours = Number(m[9] ?? 0);
  const offsetMinutes = Number(m[10] ?? 0);
  if (!isRealUtcTime(y, mo, d, h, mi, s) || offsetHours > 23 || offsetMinutes > 59) return "";
  const millis = (m[7] ?? "").padEnd(3, "0").slice(0, 3);
  const offset = (m[8] === "-" ? -1 : 1) * (offsetHours * 60 + offsetMinutes) * 60_000;
  return new Date(
    Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.${millis}Z`) - offset,
  ).toISOString();
}

// What follows the time: nothing, a host, or either one with the `:` ASA puts before its tag.
function hostSlot(tail: string): { host: string; colon: boolean } | null {
  const trimmed = tail.trim();
  const bare = trimmed.replace(/^:\s*/, "").replace(/(?:\s+:|(?<!:):)$|^:$/, "");
  return /\s/.test(bare) ? null : { host: bare === "-" ? "" : bare, colon: bare !== trimmed };
}

/** The header of one ASA line (everything before `%ASA-`), or null when it cannot be read. */
export function readAsaHeader(header: string, assumeYear: number): AsaHeader | null {
  const m = HEADER_RE.exec(header);
  if (!m) return null;
  const [, relayHost, time, tail] = m;
  const slot = hostSlot(tail);
  if (!slot) return null;
  const bsd = BSD_RE.exec(time);
  const yearInferred = bsd !== null && bsd[2] === undefined;
  const oldForm = yearInferred && !relayHost && !slot.colon;
  if (ZONES.has(slot.host) && !oldForm) return null;
  return {
    timestamp: bsd ? parseBsdTime(`${bsd[1]} ${bsd[3]}`, Number(bsd[2] ?? assumeYear)) : isoTime(time),
    host: slot.host || (relayHost?.replace(/:$/, "") ?? ""),
    yearInferred,
  };
}
