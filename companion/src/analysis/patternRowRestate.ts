// The derived sign-in rows keep one stable id while their episode is rebuilt from the observation
// store (#4043). A rebuild overwrites the forensic row, but the super-timeline dedups by id and keeps
// the text it first saw. So the super copy of such a row is restated from the forensic row.
//
// Write only: the copy is read to be rewritten, and nothing of it reaches the forensic timeline or a
// model (ARCHITECTURE.md → "The forensic / super-timeline boundary").

import { isDeepStrictEqual } from "node:util";
import { withoutAttackerRaise } from "./attackerAddressRaise.js";
import type { ForensicEvent } from "./stateTypes.js";

/** signInEpisodeId's ids (ingest/signInAfterFailuresRows.ts): one row per episode, rebuilt in place. */
const PATTERN_ROW_ID = /^(?:signin-after-failures|mfa-skip|mfa-fatigue|dormant-mfa)-[0-9a-f]{16}$/;

/** What a rebuild restates. The copy keeps its own severity, stamps and everything else. */
const RESTATED = [
  "timestamp",
  "endTimestamp",
  "count",
  "description",
  "mitreTechniques",
  "canonical",
] as const satisfies readonly (keyof ForensicEvent)[];

export const isPatternRowId = (id: string): boolean => PATTERN_ROW_ID.test(id);

export interface PatternCopyStore {
  get(caseId: string, id: string): Promise<ForensicEvent | null>;
  getMany?(caseId: string, ids: readonly string[]): Promise<ForensicEvent[]>;
  rehome(caseId: string, events: ForensicEvent[]): Promise<number>;
}

/** The super copies that no longer say what their forensic row says: as stored, and as they should be. */
export async function planPatternRestate(
  store: Pick<PatternCopyStore, "get">,
  caseId: string,
  rows: readonly ForensicEvent[],
): Promise<{ before: ForensicEvent[]; after: ForensicEvent[] }> {
  const before: ForensicEvent[] = [];
  const after: ForensicEvent[] = [];
  for (const row of rows) {
    if (!isPatternRowId(row.id)) continue;
    const copy = await store.get(caseId, row.id);
    if (!copy) continue;
    const source = withoutAttackerRaise(row);
    const restated = RESTATED.filter((k) => source[k] !== undefined).map((k) => [k, source[k]]);
    const next: ForensicEvent = { ...copy, ...Object.fromEntries(restated) };
    if (isDeepStrictEqual(next, copy)) continue;
    before.push(copy);
    after.push(next);
  }
  return { before, after };
}
