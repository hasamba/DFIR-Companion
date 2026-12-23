// #4077: the rules over the whole timeline may raise an imported row because of a row an AI path
// created (#4064). The raise stands (owner's decision); the raised row says so. The chain is run a
// second time without the AI rows: a note that reads the same there rests on imported evidence alone.
//
// The note is re-judged only when the note it names changes, and stays while that note is on the row.
// Its words never come from the AI row.

import { DERIVED_NOTE_NAMES, appendLayerNote, splitDerivedNotes } from "./derivedNote.js";
import type { ForensicEvent } from "./stateTypes.js";

export const AI_READING_NAME = "AI reading";
export const AI_READING_MARKER = `[${AI_READING_NAME}:`;

const SEPARATOR = " — ";
const EXPLANATION =
  "the other half of this match came from an AI reading (screenshot, CSV, log or agent extraction), " +
  "not an imported record; check it before relying on it";

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const OPENER = new RegExp(`\\[(${DERIVED_NOTE_NAMES.map(escapeRe).join("|")}):`, "gu");

interface NoteSpan {
  name: string;
  text: string;
}

/** Where the bracket opened at `from` closes; a note body may hold brackets of its own. */
function closingBracket(text: string, from: number): number {
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    if (text[i] === "[") depth++;
    else if (text[i] === "]" && --depth === 0) return i + 1;
  }
  return text.length;
}

/** The registered notes of a description, each with its own brackets, and the text around them. */
export function noteSpans(description: string): { notes: NoteSpan[]; rest: string } {
  const notes: NoteSpan[] = [];
  let rest = "";
  let end = 0;
  for (const m of description.matchAll(OPENER)) {
    if (m.index < end) continue;
    const close = closingBracket(description, m.index);
    notes.push({ name: m[1], text: description.slice(m.index, close) });
    rest += description.slice(end, m.index).trimEnd();
    end = close;
  }
  return { notes, rest: rest + description.slice(end) };
}

function textByName(description: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const n of noteSpans(splitDerivedNotes(description).notes).notes)
    if (n.name !== AI_READING_NAME) out.set(n.name, (out.get(n.name) ?? "") + n.text);
  return out;
}

/** The note names a row's AI reading note speaks for. */
export function aiReadingNames(description: string): string[] {
  if (!description.includes(AI_READING_MARKER)) return [];
  const names = noteSpans(description)
    .notes.filter((n) => n.name === AI_READING_NAME)
    .flatMap((n) => n.text.slice(AI_READING_MARKER.length).split(SEPARATOR)[0].split(","));
  return [...new Set(names.map((n) => n.trim()).filter(Boolean))];
}

/** The row saying that the matches in `names` lean on an AI reading; the same object when it does. */
export function withAiReading<E extends { description: string }>(row: E, names: readonly string[]): E {
  const held = noteSpans(row.description).notes.filter((n) => n.name === AI_READING_NAME);
  if (!held.length && !names.length) return row;
  const bare = held.reduce((d, n) => d.replace(` ${n.text}`, "").replace(n.text, ""), row.description);
  const description = names.length
    ? appendLayerNote(bare, AI_READING_MARKER, `${[...names].sort().join(", ")}${SEPARATOR}${EXPLANATION}`)
    : bare;
  return description === row.description ? row : { ...row, description };
}

/** One row to re-judge: the notes whose text changed, and the names its AI reading note held before. */
export interface NoteChange {
  names: string[];
  held: string[];
}

/** Per imported row id: what this run of the chain added, rewrote or removed. */
export function changedNotes(
  input: readonly ForensicEvent[],
  output: readonly ForensicEvent[],
): Map<string, NoteChange> {
  const out = new Map<string, NoteChange>();
  if (!input.some((e) => e.aiExtraction || e.description.includes(AI_READING_MARKER))) return out;
  const before = new Map(input.map((e) => [e.id, e.description]));
  for (const row of output) {
    const earlier = before.get(row.id);
    if (row.aiExtraction || earlier === undefined || earlier === row.description) continue;
    const was = textByName(earlier);
    const now = textByName(row.description);
    const names = [...new Set([...was.keys(), ...now.keys()])].filter((n) => was.get(n) !== now.get(n));
    // A pass that replaces its own note can take the AI reading note with it (certutilTransfer.ts).
    const held = aiReadingNames(earlier);
    const lost = held.length > 0 && !row.description.includes(AI_READING_MARKER);
    if (names.length || lost) out.set(row.id, { names, held });
  }
  return out;
}

/** The rows the second, AI-free run takes, or null when no second run can tell anything. */
export function aiFreeRows(
  clamped: readonly ForensicEvent[],
  changed: ReadonlyMap<string, NoteChange>,
): ForensicEvent[] | null {
  if (!changed.size || !clamped.some((e) => e.aiExtraction)) return null;
  return clamped.filter((e) => !e.aiExtraction);
}

/** `output` with each changed row's AI reading note re-judged against the AI-free run. */
export function withAiReadingNotes(
  output: ForensicEvent[],
  changed: ReadonlyMap<string, NoteChange>,
  aiFree: readonly ForensicEvent[] | null,
): ForensicEvent[] {
  if (!changed.size) return output;
  const without = new Map(aiFree?.map((e) => [e.id, textByName(e.description)]));
  return output.map((row) => {
    const change = changed.get(row.id);
    if (!change) return row;
    const { names } = change;
    const now = textByName(row.description);
    const leaning = aiFree ? names.filter((n) => without.get(row.id)?.get(n) !== now.get(n)) : [];
    const kept = change.held.filter((n) => !names.includes(n));
    return withAiReading(
      row,
      [...new Set([...kept, ...leaning])].filter((n) => now.has(n)),
    );
  });
}
