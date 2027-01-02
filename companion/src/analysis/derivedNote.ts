// One way to append a derived note to an event's description.
//
// A correlation pass that raises an event says why in a trailing "[<name>: <reason>]" note. The base
// text is clipped BEFORE the note goes on, never after: clipping the joined string let a long
// description push the note off the end while the severity bump still applied — a raised event
// with no stated reason (#939). Every pass used to clip on its own, with a bare slice, and that
// clip removed the notes EARLIER passes had appended to the same long event — the exfil marker went
// on after character 700, and the next pass's slice(0, 700) took it off again (#939 review).
//
// So: split the description at the first registered note, clip only the base, keep every existing
// note intact, append the new one. The registry (derivedNoteNames.ts) is the list of names; a note whose name is
// not there (derivedNoteNames.ts) is base text to the clip, and a later pass removes it. tests/analysis/derivedNote.test.ts
// reads every *_MARKER constant under src/analysis and fails when one is missing from this list.

import { DERIVED_NOTE_NAMES } from "./derivedNoteNames.js";

export { DERIVED_NOTE_NAMES };

export const DESCRIPTION_BASE_MAX = 700;
// The wider base cap for passes that run on every merged event and read the description as a command
// line (jndiInjection, containerEscape): it must cover the widest description an importer emits.
export const WIDE_DESCRIPTION_BASE_MAX = 1600;
// Every base cap a timeline pass passes to appendDerivedNote MUST be one of these. eventRevision clips
// a re-imported raw text at each of them to recognise a restatement of a clipped base; a pass clipping
// at any other cap makes a plain re-import write a false revision entry (#2186). derivedNote.test.ts
// fails when a pass under src/analysis passes a cap that is not one of these shared constants.
export const DERIVED_NOTE_BASE_CLIPS: readonly number[] = [DESCRIPTION_BASE_MAX, WIDE_DESCRIPTION_BASE_MAX];

/**
 * The subset of DERIVED_NOTE_NAMES whose pass LOWERS a grade rather than raising one (#1535).
 *
 * The super-timeline's cap evicts a row that a named rule deliberately graded Info AFTER ordinary
 * bulk Info telemetry (analysis/setAsideRows.ts), and this is how a pass that states its reason
 * through the shared helper qualifies without the store learning its name. If you are adding a
 * `*_MARKER` to the registry and your pass lowers a severity, add the name here too.
 */
export const DERIVED_NOTE_DOWNGRADES: readonly string[] = [
  "build-time",
  "own-child handle",
  "normal OS behaviour",
  "lab-setup",
];

/**
 * Notes that state a fact and move no grade (#4233). A Sigma re-grade compares a row that carries one
 * with the same row without its notes, so eventRevision.ts must not read the note as the reason the
 * stored grade is higher. Never list a note whose writer raises or lowers a grade ("look-alike
 * account" and "bidi masquerade" raise): a plain re-import would then record a false drop.
 */
export const DERIVED_NOTE_GRADELESS: readonly string[] = [
  "Azure command",
  "Azure role grant",
  "named location",
  "also in the gateway log",
  "also reported",
];

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// The first registered note, and everything after it. Anchored to a registered NAME so an
// importer's own bracket — "[risk: high]", "[DENIED: …]" — stays base text and is clipped with it.
// `(?<!\s)` (#3881): the leftmost `\s*X` match always starts at the head of a whitespace run, so
// rejecting a start inside the run removes no match and stops a quadratic rescan of a long run.
const FIRST_NOTE = new RegExp(`(?<!\\s)\\s*\\[(?:${DERIVED_NOTE_NAMES.map(escapeRe).join("|")}):`, "u");

/**
 * The base text and the registered notes, apart. `notes` is "" when no pass has raised the event.
 * Every reader that shortens a description goes through this split, so a note a pass appended is
 * never cut through its middle: the AI prompt renderer (promptDescription.ts, #959) shows the model
 * the reason an event was raised, however long the base text ran.
 */
export function splitDerivedNotes(description: string | undefined): { base: string; notes: string } {
  const text = description ?? "";
  const at = FIRST_NOTE.exec(text)?.index ?? -1;
  if (at < 0) return { base: text, notes: "" };
  return { base: text.slice(0, at), notes: text.slice(at).trim() };
}

/**
 * The description with `<marker> <note>]` appended after a clipped base and every existing note.
 * The note body is neutralised (#2574): a body quotes attacker-chosen names (a renamed file, a
 * look-alike account, a bulk-read object), and one holding note syntax must not open a second note.
 */
export function appendDerivedNote(
  description: string | undefined,
  marker: string,
  note: string,
  baseMax: number = DESCRIPTION_BASE_MAX,
): string {
  const { base: rawBase, notes: existing } = splitDerivedNotes(description);
  const base = rawBase.slice(0, baseMax).trimEnd();
  const body = neutraliseForgedNotes(note.trim());
  return [base, existing, `${marker} ${body}]`].filter(Boolean).join(" ").trim();
}

/**
 * A note that is a reversible LAYER over the row (#4029), so nothing under it may be clipped or trimmed:
 * appendLayerNote then removeLayerNote gives the description back character for character.
 */
export function appendLayerNote(description: string, marker: string, note: string): string {
  const text = `${marker} ${neutraliseForgedNotes(note.trim())}]`;
  return description ? `${description} ${text}` : text;
}

/** The description without that note (its last copy); unchanged when it does not hold it. */
export function removeLayerNote(description: string, marker: string, note: string): string {
  const text = `${marker} ${neutraliseForgedNotes(note.trim())}]`;
  if (description === text) return "";
  const at = description.lastIndexOf(` ${text}`);
  return at < 0 ? description : description.slice(0, at) + description.slice(at + text.length + 1);
}

/** A security setting a PowerShell pipeline only read (powershellSettingRead.ts); a merge reads it too. */
export const SETTING_READ_MARKER = "[setting only read:";

/** The all-day replication requests of one server, as one row (mdeHuntingReplication.ts, #4140). */
export const STEADY_REPLICATION_MARKER = "[steady replication:";

/** A derived sign-in row's "its evidence no longer supports it" note (patternRowSupport.ts, #4048). */
export const LATER_EVIDENCE_MARKER = "[later evidence:";
const ANY_LATER_EVIDENCE_NOTE = / ?\[later evidence: [^[\]]*\]/g;

/** The row without the note; the same object when it holds none. */
export function withoutLaterEvidenceNote<E extends { description: string }>(row: E): E {
  if (!row.description.includes(LATER_EVIDENCE_MARKER)) return row;
  return { ...row, description: row.description.replace(ANY_LATER_EVIDENCE_NOTE, "") };
}

/**
 * A rebuild restates a row by id; it has not judged the note the stored row carries. So the note stays
 * on the new text, and only the pass that verifies the row qualifies again takes it off.
 */
export function carryLaterEvidenceNote(held: string, next: string): string {
  if (!held.includes(LATER_EVIDENCE_MARKER) || next.includes(LATER_EVIDENCE_MARKER)) return next;
  return `${next}${(held.match(ANY_LATER_EVIDENCE_NOTE) ?? []).join("")}`;
}

// ── Forged notes (#2574) ──────────────────────────────────────────────────────────────────────────
// Importers write attacker-chosen names into descriptions. A name holding "[look-alike account: …]"
// read exactly like a product note, split the description there (splitDerivedNotes), and — worse —
// tripped the passes that skip a row already carrying their marker, so the REAL note and its raise
// never landed. Every importer row is neutralised once, at the aggregator seam (eventAggregate.ts),
// before any pass can note it; a writer that notes a row before aggregation neutralises it first
// (appendRowNote). Only note-shaped brackets are touched, so "[FAILED]", "[risk: high]",
// "[System.Convert]" and "file[1].exe" stay byte-identical — no eventRevision noise on re-import.

/** The pair a forged note's brackets become: visibly not a note, one BMP unit each, NFKC-stable. */
export const FORGED_NOTE_OPEN = "\u27E6";
export const FORGED_NOTE_CLOSE = "\u27E7";

// The two BEC-pairing tails m365BecPairing.ts appends without a registered name.
const UNREGISTERED_NOTE_OPENERS = [
  "hides mail\\s*;",
  "[^\\[\\]]{0,200}?granted to a user created within 24 hours",
];
const FORGED_OPENER = new RegExp(
  `\\[(?=\\s*(?:(?:${DERIVED_NOTE_NAMES.map(escapeRe).join("|")})\\s*:|${UNREGISTERED_NOTE_OPENERS.join("|")}))`,
  "giu",
);

/**
 * `text` with every note-shaped bracket pair rewritten to ⟦ ⟧ — nested ones too, so
 * "[renamed binary: [look-alike account: x]]" leaves no opener behind. Idempotent; unchanged when
 * there is none. Each rewritten opener takes the first `]` after it that no earlier opener took.
 */
export function neutraliseForgedNotes(text: string): string {
  FORGED_OPENER.lastIndex = 0;
  if (!FORGED_OPENER.test(text)) return text;
  const chars = text.split(""); // UTF-16 units, the same indices indexOf and exec report
  const taken = new Set<number>();
  FORGED_OPENER.lastIndex = 0;
  for (let m = FORGED_OPENER.exec(text); m; m = FORGED_OPENER.exec(text)) {
    chars[m.index] = FORGED_NOTE_OPEN;
    let close = text.indexOf("]", m.index + 1);
    while (close >= 0 && taken.has(close)) close = text.indexOf("]", close + 1);
    if (close >= 0) {
      taken.add(close);
      chars[close] = FORGED_NOTE_CLOSE;
    }
  }
  return chars.join("");
}

// Set ONLY by neutraliseRowNotes, so no writer can claim a row is clean without cleaning it. Object
// spread copies symbol keys, so a `{ ...row }` keeps it; JSON drops it, so it never persists.
const NEUTRALISED = Symbol("derivedNote.neutralised");
type NoteRow = { description: string; [NEUTRALISED]?: true };

/** Neutralise a row's description once, in place (rows are mutated at the import seam), and mark it. */
export function neutraliseRowNotes<T extends { description: string }>(row: T): T {
  const r = row as T & NoteRow;
  if (r[NEUTRALISED]) return row;
  r.description = neutraliseForgedNotes(r.description);
  r[NEUTRALISED] = true;
  return row;
}

/** Carry the mark to a row built from a marked one (the aggregator's output event). */
export function carryNoteMark(from: object, to: object): void {
  if ((from as NoteRow)[NEUTRALISED]) (to as NoteRow)[NEUTRALISED] = true;
}

/** For a writer that notes an importer row BEFORE aggregation: neutralise the row, then append. */
export function appendRowNote(
  row: { description: string },
  marker: string,
  note: string,
  baseMax: number = DESCRIPTION_BASE_MAX,
): string {
  return appendDerivedNote(neutraliseRowNotes(row).description, marker, note, baseMax);
}
