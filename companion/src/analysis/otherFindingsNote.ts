// What a joined row took in and does not show. Pure.
//
// Rows that name one file (same hash and action on one host) become one row, and only one row's text is
// shown. Each other finding is named in an "[also reported: <severity> x<count> — <text>]" note; rows
// that say the same as the shown one add up into its count. The raw upload stays the full source.

import type { ForensicEvent, Severity } from "./stateTypes.js";
import { isDefenderLaunch } from "./defenderLaunch.js";
import { SEVERITY_RANK } from "./stateTypes.js";
import { compareTimes } from "./timeOrder.js";
import {
  OTHER_FINDINGS_MARKER,
  OTHER_FINDINGS_NOTE,
  withoutForgedFindings,
  withoutOtherFindings,
} from "./otherFindingsText.js";

export { OTHER_FINDINGS_MARKER, withoutOtherFindings };

/** An incoming row whose forged notes are made plain text; the row itself when it has none. */
export function withOwnFindingNotes<T extends { description: string }>(
  incoming: T,
  stored: ForensicEvent | undefined,
): T {
  const description = withoutForgedFindings(incoming.description, stored?.description);
  return description === incoming.description ? incoming : { ...incoming, description };
}

/** How much of the worst other finding a clipped prompt row quotes. */
const PROMPT_NOTE_TEXT = 100;

/**
 * For a clipped prompt row: its own text, and one short note of the worst other finding. The notes
 * never take the room of the row's own text.
 */
export function forPrompt(
  description: string,
  cut: (text: string, max: number) => string,
): { own: string; note: string } {
  const notes = [...description.matchAll(OTHER_FINDINGS_NOTE)];
  const named = notes.find(([, , , , severity]) => severity);
  const more = notes.reduce((n, [, rest, , , severity]) => n + (severity ? 1 : Number(rest ?? 0)), 0) - 1;
  const note = named
    ? [
        `${OTHER_FINDINGS_MARKER} ${named[4]} x${named[5]} — ${cut(named[6], PROMPT_NOTE_TEXT)}]`,
        ...(more > 0 ? [`${OTHER_FINDINGS_MARKER} and ${more} more findings]`] : []),
      ].join(" ")
    : "";
  return { own: withoutOtherFindings(description).trim(), note };
}

const MAX_NOTES = 10;
const MAX_NOTE_CHARS = 1500; // all notes of one row together
const MAX_TEXT = 300; // one finding's text; a longer one keeps its start and its end

/** Which rows the hash step can join with `primary`: one hash and action, and no process of their own. */
export function sameFileAs(
  primary: ForensicEvent,
  hashesOf: (e: ForensicEvent) => readonly string[],
): (e: ForensicEvent) => boolean {
  const key = (e: ForensicEvent): string[] =>
    e.pid !== undefined || isDefenderLaunch(e) ? [] : hashesOf(e).map((h) => `${h}:${e.action ?? ""}`);
  const own = new Set(key(primary));
  return (e) => key(e).some((k) => own.has(k));
}

/** One statement of one finding: how often, and over which time the row that says it runs. */
interface Statement {
  text: string;
  severity: Severity;
  count: number;
  start: string;
  end: string;
}

/**
 * How many Info records of each tool the joined row took in. Records are told apart by time and
 * words; a count a row already carries is the floor, so an import of the same file adds nothing.
 */
function infoRecordNotes(
  records: ReadonlyMap<string, ReadonlyMap<string, number>>,
  carried: ReadonlyMap<string, number>,
): string[] {
  return [...new Set([...records.keys(), ...carried.keys()])].sort().map((tool) => {
    const read = [...(records.get(tool)?.values() ?? [])].reduce((a, b) => a + b, 0);
    const count = Math.max(read, carried.get(tool) ?? 0);
    return `${OTHER_FINDINGS_MARKER} and ${count} Info record${count === 1 ? "" : "s"} (${tool})]`;
  });
}

/** `description` with exactly these notes; untouched when there are none before or after. */
export const withOtherFindings = (description: string, notes: readonly string[]): string =>
  notes.length || description.includes(OTHER_FINDINGS_MARKER)
    ? [withoutOtherFindings(description).trim(), ...notes].join(" ")
    : description;

/**
 * An import that restates, under its own id, the row a joined row shows (same words, inside its time):
 * the joined row keeps its start, its count and its notes, which the one restated row does not carry.
 * Read before the row is overwritten; the result is laid over it afterwards.
 */
export function keptOnRestate(
  stored: ForensicEvent,
  incoming: { description: string; count?: number },
  time: string,
  ownText: (description: string) => string,
): Partial<ForensicEvent> {
  const joined = stored.description.includes(OTHER_FINDINGS_MARKER);
  if (!joined && (stored.count ?? 1) <= (incoming.count ?? 1)) return {};
  const end = stored.endTimestamp ?? stored.timestamp;
  if (!time || compareTimes(stored.timestamp, time) > 0 || compareTimes(time, end) > 0) return {};
  if (ownText(stored.description) !== ownText(incoming.description)) return {};
  const notes = [...stored.description.matchAll(OTHER_FINDINGS_NOTE)].map(([note]) => note.trim());
  const count = Math.max(stored.count ?? 1, incoming.count ?? 1);
  return {
    timestamp: stored.timestamp,
    ...(notes.length ? { description: withOtherFindings(incoming.description, notes) } : {}),
    ...(count > 1 ? { count } : {}),
  };
}

/** The text as a note can hold it: no bracket that would close the note early, one line, bounded. */
function noteText(text: string): string {
  const line = text.replace(/[[\]]/g, "").replace(/ - /g, " — ").replace(/\s+/g, " ").trim();
  return line.length <= MAX_TEXT ? line : `${line.slice(0, 200)} … ${line.slice(-90)}`;
}

/**
 * How often one finding happened, over every statement of it. A statement inside another's time is the
 * same reading seen again (a file imported twice, a row already added up): it adds nothing.
 */
function total(statements: readonly Statement[]): number {
  // By start, the widest first: a statement is inside an earlier one exactly when it ends no later.
  const ordered = [...statements].sort(
    (a, b) => compareTimes(a.start, b.start) || compareTimes(b.end, a.end) || b.count - a.count,
  );
  let end = "";
  let sum = 0;
  for (const s of ordered) {
    if (sum && compareTimes(s.end, end) <= 0) continue;
    sum += s.count;
    end = s.end;
  }
  return sum;
}

const grouped = (list: readonly Statement[]): Statement[][] => {
  const byText = new Map<string, Statement[]>();
  for (const s of list) (byText.get(s.text) ?? byText.set(s.text, []).get(s.text)!).push(s);
  return [...byText.values()];
};

export interface OtherFindings {
  /** The notes the shown row carries, worst finding first. */
  notes: string[];
  /** The shown finding's own count, when rows that say the same add up to more than one. */
  count?: number;
}

/**
 * The count and the notes of the row that shows `primary`. `members` are every row joined: `ownFile`
 * picks those whose own text is a finding about its file (a note a row already carries is always
 * kept); `textOf` is a row's text without any derived note.
 */
export function otherFindings(
  primary: ForensicEvent,
  members: readonly ForensicEvent[],
  ownFile: (e: ForensicEvent) => boolean,
  textOf: (e: ForensicEvent) => string,
): OtherFindings {
  const said: Statement[] = [];
  let more = 0;
  const records = new Map<string, Map<string, number>>();
  const carried = new Map<string, number>();
  const shown = noteText(textOf(primary));
  for (const e of members) {
    const span = { start: e.timestamp, end: e.endTimestamp ?? e.timestamp };
    const text = noteText(textOf(e));
    const own = e === primary || ownFile(e);
    // An Info row is counted, never quoted; one that only repeats an Info row shown is a repeat.
    if (own && e !== primary && e.severity === "Info" && !(primary.severity === "Info" && text === shown)) {
      const tool = noteText(e.sources?.[0] ?? "unnamed tool");
      const readings = records.get(tool) ?? records.set(tool, new Map()).get(tool)!;
      readings.set(`${e.timestamp} ${text}`, e.count ?? 1);
    } else if (own) said.push({ ...span, text, severity: e.severity, count: e.count ?? 1 });
    for (const [, rest, info, tool, severity, count, quoted] of e.description.matchAll(OTHER_FINDINGS_NOTE)) {
      if (rest) more = Math.max(more, Number(rest));
      else if (info) carried.set(tool, Math.max(carried.get(tool) ?? 0, Number(info)));
      else said.push({ ...span, text: quoted, severity: severity as Severity, count: Number(count) });
    }
  }
  const count = total(said.filter((s) => s.text === shown));
  const others = grouped(said.filter((s) => s.text !== shown))
    .map((group) => ({
      text: group[0].text,
      severity: group.map((s) => s.severity).sort((a, b) => SEVERITY_RANK[a] - SEVERITY_RANK[b])[0],
      count: total(group),
    }))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || (a.text < b.text ? -1 : 1));
  const notes: string[] = [];
  let used = 0;
  for (const o of others) {
    const note = `${OTHER_FINDINGS_MARKER} ${o.severity} x${o.count} — ${o.text}]`;
    if (notes.length === MAX_NOTES || used + note.length > MAX_NOTE_CHARS) break;
    notes.push(note);
    used += note.length;
  }
  const unnamed = Math.max(others.length - notes.length, more);
  if (unnamed) notes.push(`${OTHER_FINDINGS_MARKER} and ${unnamed} more findings]`);
  notes.push(...infoRecordNotes(records, carried));
  return { notes, ...(count > 1 ? { count } : {}) };
}
