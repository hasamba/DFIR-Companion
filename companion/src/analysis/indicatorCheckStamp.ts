// Whether the forensic rows a check read are still the case's forensic rows (#4385). The answer is a
// digest of the stored rows, which takes seconds on a large case, behind a cheap gate:
//
//  - merge_generation, which triggers raise on every insert, update and delete of a forensic or IOC
//    row (caseSqliteSchema.ts). Unchanged, the rows are unchanged.
//  - a mark written into the database before a digest is taken. The counter lives in the database
//    file, so a backup put back (or a file re-created) can reach the same number with other rows;
//    such a file does not hold the latest mark.

import { randomUUID } from "node:crypto";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import type { StateStore } from "./stateStore.js";

export interface ForensicGate {
  generation: number;
  mark: string;
}

/** A gate no database answers with: the next look takes the digest again. */
const UNCERTIFIED: ForensicGate = { generation: -1, mark: "" };

export interface ForensicSnapshot {
  digest: string;
  /** Where the counter and mark stood for exactly these rows. */
  gate: ForensicGate;
}

export const sameGate = (a: ForensicGate, b: ForensicGate): boolean =>
  a.generation >= 0 && a.generation === b.generation && a.mark === b.mark;

export const forensicGate = (stateStore: StateStore, caseId: string): Promise<ForensicGate> =>
  caseSqliteWorker.request<ForensicGate>({ op: "forensicGate", dbPath: stateStore.databasePath(caseId) });

/**
 * The digest and its gate. `mayWrite` is false for a closed case, whose gate is then held in memory
 * only. The gate is certified only when nothing was written between the mark and the digest.
 */
export async function forensicSnapshot(
  stateStore: StateStore,
  caseId: string,
  mayWrite: boolean,
): Promise<ForensicSnapshot> {
  const dbPath = stateStore.databasePath(caseId);
  const mark = mayWrite ? randomUUID() : "";
  const markedAt = mayWrite
    ? await caseSqliteWorker.request<number>({ op: "markIndicatorCheck", dbPath, mark })
    : undefined;
  const { digest, ...gate } = await caseSqliteWorker.request<ForensicGate & { digest: string }>({
    op: "forensicDigest",
    dbPath,
  });
  const held = !mayWrite || (gate.mark === mark && gate.generation === markedAt);
  return { digest, gate: held ? gate : UNCERTIFIED };
}
