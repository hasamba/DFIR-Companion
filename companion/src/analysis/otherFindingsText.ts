// The text of the "also reported" note, for the readers of a row's own facts. otherFindingsNote.ts
// writes it. Pure, and in the shared layer so the canonical record can read past it.

/** Registered in derivedNoteNames.ts, so no duplicate key and no hash or path scan reads the note. */
export const OTHER_FINDINGS_MARKER = "[also reported:";

/**
 * One note, whole: the count of unnamed findings; the count of Info records and their tool (an Info
 * row's words are never quoted: nothing graded Info reaches a model); or a finding's grade, count, text.
 */
export const OTHER_FINDINGS_NOTE =
  /\s*\[also reported: (?:and (\d+) more findings|and (\d+) Info records? \(([^\]]*)\)|(Critical|High|Medium|Low) x(\d+) — ([^\]]*))\]/g;

export const withoutOtherFindings = (description: string): string =>
  description.includes(OTHER_FINDINGS_MARKER) ? description.replace(OTHER_FINDINGS_NOTE, "") : description;

/** The row without the quoted findings of other rows. */
export const ownWords = <T extends { description: string }>(e: T): T =>
  e.description.includes(OTHER_FINDINGS_MARKER)
    ? { ...e, description: withoutOtherFindings(e.description) }
    : e;
