// The super-timeline half of the derived notes (#4077, #4086). A rule can note a row the
// super-timeline already holds (the AI reading note, a match a later import completes, a settle
// step), and the store keeps the text it first saw. So the copy takes the forensic row's notes; its
// own base text and severity stay.
//
// Write only: the copy is read to be rewritten, and nothing of it reaches the forensic timeline or a
// model (ARCHITECTURE.md → "The forensic / super-timeline boundary").

import { noteSpans } from "./aiPartnerNote.js";
import { withoutAttackerRaise } from "./attackerAddressRaise.js";
import { SUPER_RESTATED_NOTE_NAMES, UNNAMED_SUFFIX_OPENERS } from "./derivedNoteNames.js";
import type { PatternCopyStore } from "./patternRowRestate.js";
import type { ForensicEvent } from "./stateTypes.js";
import { getServerLogger } from "../logging/serverLogger.js";

const RESTATED: ReadonlySet<string> = new Set(SUPER_RESTATED_NOTE_NAMES);

const UNNAMED_AT_END = new RegExp(`${UNNAMED_SUFFIX_OPENERS}[^\\[\\]]*\\]$`);

/**
 * The restated notes in the run at the END of a text, first one first, as the super content key reads
 * it (caseSqliteWorkerSuperKey.ts): the same words in the middle are the source's own.
 */
function trailingOwned(text: string): { start: number; text: string }[] {
  let from = 0;
  const spans = noteSpans(text).notes.map((note) => {
    const start = text.indexOf(note.text, from);
    from = start + note.text.length;
    return { ...note, start, end: from };
  });
  const found: { start: number; text: string }[] = [];
  let head = text.trimEnd().length;
  for (;;) {
    const span = spans.find((s) => s.end === head && s.text.endsWith("]"));
    const start = span ? span.start : (UNNAMED_AT_END.exec(text.slice(0, head))?.index ?? -1);
    if (start < 0) return found;
    if (span && RESTATED.has(span.name)) found.unshift(span);
    head = text.slice(0, start).trimEnd().length;
  }
}

const ownedNotes = (text: string): string[] => trailingOwned(text).map((n) => n.text);

/** True when the row carries a note its super copy takes from it. */
export const hasRestatedNote = (e: Pick<ForensicEvent, "description">): boolean =>
  e.description.includes("[") && ownedNotes(e.description).length > 0;

/** `copy` with the restated notes as `source` has them; `copy` itself when it has them already. */
function restated(copy: string, source: string): string {
  const spans = trailingOwned(copy);
  const held = spans.map((n) => n.text);
  const owned = ownedNotes(source);
  if (held.length === owned.length && held.every((note, i) => note === owned[i])) return copy;
  // Cut by place, last one first: the source may hold the same words earlier in its text.
  const bare = spans.reduceRight(
    (d, n) => d.slice(0, n.start).trimEnd() + d.slice(n.start + n.text.length),
    copy,
  );
  return [bare, ...owned].filter(Boolean).join(" ");
}

const READ_PAGE = 500;

type CopyReader = Pick<PatternCopyStore, "get" | "getMany">;

/** The stored copies of `rows`, by id, read a page at a time where the store can. */
async function copiesOf(
  store: CopyReader,
  caseId: string,
  rows: readonly ForensicEvent[],
): Promise<Map<string, ForensicEvent>> {
  const found: ForensicEvent[] = [];
  for (let i = 0; i < rows.length; i += READ_PAGE) {
    const ids = rows.slice(i, i + READ_PAGE).map((row) => row.id);
    if (store.getMany) found.push(...(await store.getMany(caseId, ids)));
    else
      for (const id of ids) {
        const copy = await store.get(caseId, id);
        if (copy) found.push(copy);
      }
  }
  return new Map(found.map((copy) => [copy.id, copy]));
}

/** With `earlier`, only a row whose text changed and that holds, or held, a note is worth a read. */
function changedNoted(
  rows: readonly ForensicEvent[],
  earlier: readonly ForensicEvent[] | undefined,
): readonly ForensicEvent[] {
  if (!earlier) return rows;
  const was = new Map(earlier.map((e) => [e.id, e.description]));
  return rows.filter((row) => {
    const held = was.get(row.id);
    if (held === row.description) return false;
    return hasRestatedNote(row) || hasRestatedNote({ description: held ?? "" });
  });
}

/**
 * The copies of `rows` that no longer say what the forensic rows say: as stored, and as they should
 * be. With `earlier` (the rows as they read before), only the rows whose text changed and that hold,
 * or held, a note. Without it every row given is checked, so a note that is gone leaves the copy.
 */
export async function planAiReadingRestate(
  store: CopyReader,
  caseId: string,
  rows: readonly ForensicEvent[],
  earlier?: readonly ForensicEvent[],
): Promise<{ before: ForensicEvent[]; after: ForensicEvent[] }> {
  const candidates = changedNoted(rows, earlier);
  const copies = await copiesOf(store, caseId, candidates);
  const before: ForensicEvent[] = [];
  const after: ForensicEvent[] = [];
  for (const row of candidates) {
    const copy = copies.get(row.id);
    if (!copy) continue;
    const description = restated(copy.description, withoutAttackerRaise(row).description);
    if (description === copy.description) continue;
    before.push(copy);
    after.push({ ...copy, description });
  }
  return { before, after };
}

/**
 * Restate the copies of `rows` (`earlier`: see planAiReadingRestate). Non-fatal, like every
 * super-timeline write: a failure is logged.
 */
export async function restateAiReadingRows(
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  rows: readonly ForensicEvent[],
  earlier?: readonly ForensicEvent[],
): Promise<number> {
  const { get, getMany, rehome } = superStore ?? {};
  if (!get || !rehome) return 0;
  try {
    const copies = { get: get.bind(superStore), getMany: getMany?.bind(superStore) };
    const { after } = await planAiReadingRestate(copies, caseId, rows, earlier);
    return after.length ? await rehome.call(superStore, caseId, after) : 0;
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: super-timeline copies of noted rows not updated — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
    return 0;
  }
}
