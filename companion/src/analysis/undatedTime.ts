// An importer's record time that is not a time at all (#3783). normalizeTime hands text it cannot
// read back unchanged, so free text such as "yesterday-ish" became the event's timestamp and sorted,
// filtered and correlated as if it were one. Hayabusa fixed this for itself (#2063); this is the same
// contract for the cloud importers: the row is kept, its time is left empty, and the import note
// counts it. The raw text stays in the canonical envelope's `observed` field where one is built.

import { normalizeTime } from "./siemImport.js";

// A date written as digits with separators ("18/12/2026", "18.12.2026"): a display-formatted
// portal export in a day-first locale. Date.parse cannot read it, but it IS a time, and the
// Advanced Hunting CSV path keeps such a time as written with its own note (#3750).
const DATE_SHAPED = /\d{1,4}[./-]\d{1,2}[./-]\d{1,4}/;

/** normalizeTime, or "" when the text is not a time at all. Pure. */
export function normalizeTimeOrEmpty(raw: string): string {
  const out = normalizeTime(raw);
  if (!out || !Number.isNaN(Date.parse(out)) || DATE_SHAPED.test(out)) return out;
  return "";
}

/** Whether a non-empty raw time was emptied by normalizeTimeOrEmpty. */
export function isUnreadableTime(raw: string, normalized: string): boolean {
  return raw.trim() !== "" && normalized === "";
}

/** The import note's clause for rows kept with an unreadable time, or "" when there are none. */
export function undatedTimeClause(count: number): string {
  return count > 0 ? `${count} record(s) with an unreadable time, kept undated` : "";
}

/** The clause as an import-note suffix ("; …"), or "" when there are none (#3806). */
export function undatedTimeNote(count: number | undefined): string {
  return count ? `; ${undatedTimeClause(count)}` : "";
}

/**
 * Whether a record was kept undated because its raw time is unreadable (#3806): the raw text is
 * not a time, and a row it mapped to carries no time. A record that mapped to no row counts nothing.
 */
export function recordLeftUndated(raw: string, rows: readonly { timestamp: string }[]): boolean {
  return rows.some((r) => r.timestamp === "") && isUnreadableTime(raw, normalizeTimeOrEmpty(raw));
}
