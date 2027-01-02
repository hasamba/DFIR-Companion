// The SIEM importers' record-time normalizer. It lives in its own leaf module, out of siemImport.ts,
// so undatedTime.ts can use it and siemImport.ts can use undatedTime.ts with no import cycle (#3858).

import { MONTHS, parseBsdTime } from "./bsdTime.js";
import { toUtcIso } from "./timeUtc.js";

// Normalize a "YYYY-MM-DD HH:MM:SS(.fff)" (Sysmon UtcTime) to ISO "…Z"; pass ISO through
// toUtcIso (which converts a numeric offset to UTC and leaves "…Z"/naive untouched). The zone words
// that already mean UTC — "Z", "UTC", "GMT", Go's "+0000 UTC" — read the same as no zone at all.
const UTC_STAMP = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(\.\d+)?(?:Z| ?(?:UTC|GMT)| \+0000 UTC)?$/;

export function normalizeTime(s: string): string {
  const t = s.trim();
  if (!t) return "";
  const m = UTC_STAMP.exec(t);
  if (m) return `${m[1]}T${m[2]}${m[3] ?? ""}Z`;
  const kib = parseKibanaDate(t);
  if (kib) return kib;
  return toUtcIso(t);
}

// Kibana's Discover / CSV-export display format, e.g. "May 7, 2026 @ 16:31:04.000". Carries no
// timezone, so — consistent with this codebase's naive-time convention — we read it as UTC. (Kibana
// renders in the browser TZ unless `dateFormat:tz` is UTC; without offset info that's unrecoverable.)
const KIBANA_DATE = /^([A-Z][a-z]{2}) (\d{1,2}), (\d{4}) @ (\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?$/;
function parseKibanaDate(t: string): string {
  const m = KIBANA_DATE.exec(t);
  if (!m) return "";
  const mon = MONTHS[m[1]];
  if (!mon) return "";
  const ms = (m[7] ?? "").padEnd(3, "0");
  return `${m[3]}-${mon}-${m[2].padStart(2, "0")}T${m[4]}:${m[5]}:${m[6]}.${ms || "000"}Z`;
}

// A zone after the clock: "…00Z", "…00+03:00", "…00.5 -0500", "… GMT".
const STATES_ZONE = /(?:\d:\d\d(?:\.\d+)?(?: ?[APap][Mm])? ?(?:Z|[+-]\d{2}:?\d{2})|[ ](?:UTC|GMT))$/;

/**
 * The moment a record time states, in ms, read as UTC when it states no zone — so the answer does not
 * depend on the server's zone. NaN when it is not a time. A time with no year takes the shared
 * yearless rule (the current year).
 */
export function recordedMillis(raw: string): number {
  // The usual "…Z" stamp needs none of the reading below, and a large upload has tens of thousands.
  if (raw.endsWith("Z")) {
    const ms = Date.parse(raw);
    if (!Number.isNaN(ms)) return ms;
  }
  const t = normalizeTime(raw);
  const yearless = parseBsdTime(t, new Date().getUTCFullYear());
  if (yearless) return Date.parse(yearless);
  return Date.parse(!t.includes(":") || STATES_ZONE.test(t) ? t : `${t} UTC`);
}
