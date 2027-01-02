// The text of the "also reported" note, for the readers of a row's own facts. otherFindingsNote.ts
// writes it. Pure, and in the shared layer so the canonical record can read past it.

const FORGED_NOTE_OPEN = "\u27E6"; // as derivedNote.ts writes it; the shared layer cannot import that

/** Registered in derivedNoteNames.ts, so no duplicate key and no hash or path scan reads the note. */
export const OTHER_FINDINGS_MARKER = "[also reported:";

/**
 * One note, whole: the count of unnamed findings; the count of Info records and their tool (an Info
 * row's words are never quoted: nothing graded Info reaches a model); or a finding's grade, count, text.
 */
export const OTHER_FINDINGS_NOTE =
  / ?\[also reported: (?:and (\d+) more findings|and (\d+) Info records? \(([^\]]*)\)|(Critical|High|Medium|Low) x(\d+) — ([^\]]*))\]/g;

export const withoutOtherFindings = (description: string): string =>
  description.includes(OTHER_FINDINGS_MARKER) ? description.replace(OTHER_FINDINGS_NOTE, "") : description;

/** The row without the quoted findings of other rows. */
export const ownWords = <T extends { description: string }>(e: T): T =>
  e.description?.includes(OTHER_FINDINGS_MARKER) // a damaged stored row can lack its text
    ? { ...e, description: withoutOtherFindings(e.description) }
    : e;

const OPENER = /\[(?=\s*also reported\s*:)/giu;

/**
 * Evidence text that looks like this note made visibly not one (#2574): only the correlation writes the
 * note, so one in an incoming row is forged, unless the stored row it restates holds the same words.
 */
export const withoutForgedFindings = (description: string, stored = ""): string =>
  description.replace(OPENER, (open, at: number) => {
    const close = description.indexOf("]", at);
    return close > at && stored.includes(description.slice(at, close + 1)) ? open : FORGED_NOTE_OPEN;
  });
