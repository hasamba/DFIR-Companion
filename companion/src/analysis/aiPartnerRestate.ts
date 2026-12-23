// The super-timeline half of the AI reading note (#4077). A rule can raise a row the super-timeline
// already holds, and the store keeps the text it first saw. So the copy takes, from the forensic row,
// the AI reading note and the match notes it names; its own base text, severity and other notes stay.
//
// Write only: the copy is read to be rewritten, and nothing of it reaches the forensic timeline or a
// model (ARCHITECTURE.md → "The forensic / super-timeline boundary").

import { AI_READING_MARKER, AI_READING_NAME, aiReadingNames, noteSpans } from "./aiPartnerNote.js";
import { withoutAttackerRaise } from "./attackerAddressRaise.js";
import type { PatternCopyStore } from "./patternRowRestate.js";
import type { ForensicEvent } from "./stateTypes.js";
import { getServerLogger } from "../logging/serverLogger.js";

export const hasAiReading = (e: ForensicEvent): boolean => e.description.includes(AI_READING_MARKER);

/** `copy` with the named notes and the AI reading note as `source` has them. */
function restated(copy: string, source: string, names: ReadonlySet<string>): string {
  const owned = (text: string) => noteSpans(text).notes.filter((n) => names.has(n.name));
  const bare = owned(copy).reduce((d, n) => d.replace(` ${n.text}`, "").replace(n.text, ""), copy);
  return [bare, ...owned(source).map((n) => n.text)].filter(Boolean).join(" ");
}

/** The copies of `rows` that no longer say what the forensic rows say: as stored, and as they should be. */
export async function planAiReadingRestate(
  store: Pick<PatternCopyStore, "get">,
  caseId: string,
  rows: readonly ForensicEvent[],
  earlier: readonly ForensicEvent[] = [],
): Promise<{ before: ForensicEvent[]; after: ForensicEvent[] }> {
  const was = new Map(earlier.filter(hasAiReading).map((e) => [e.id, e.description]));
  const before: ForensicEvent[] = [];
  const after: ForensicEvent[] = [];
  for (const row of rows) {
    const held = was.get(row.id);
    if (held === undefined && !hasAiReading(row)) continue;
    const copy = await store.get(caseId, row.id);
    if (!copy) continue;
    const source = withoutAttackerRaise(row).description;
    // The copy's own names too: a match the rules withdrew leaves the copy with it.
    const spoken = [held ?? "", source, copy.description].flatMap(aiReadingNames);
    const names = new Set([AI_READING_NAME, ...spoken]);
    const description = restated(copy.description, source, names);
    if (description === copy.description) continue;
    before.push(copy);
    after.push({ ...copy, description });
  }
  return { before, after };
}

/**
 * Restate the copies of `rows`. `earlier` holds those rows as they read before, so a note that went
 * away leaves the copy too. Non-fatal, like every super-timeline write: a failure is logged.
 */
export async function restateAiReadingRows(
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  rows: readonly ForensicEvent[],
  earlier: readonly ForensicEvent[] = [],
): Promise<number> {
  const { get, rehome } = superStore ?? {};
  if (!get || !rehome) return 0;
  try {
    const copies = { get: get.bind(superStore) };
    const { after } = await planAiReadingRestate(copies, caseId, rows, earlier);
    return after.length ? await rehome.call(superStore, caseId, after) : 0;
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: super-timeline copies of rows with an AI reading note not updated — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
    return 0;
  }
}
