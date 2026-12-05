// SRUM network-usage rows (KAPE / SrumECmd) through the case's record ledger (#3361 part C).
//
// The KAPE importer parses one CSV and maps it row by row; only its SRUM profile folds rows into
// counted groups (one per application, user and interface), so only SRUM rows are classified. The rows
// are classified BEFORE the mapping loop, by index, and the loop then skips a row the case already
// holds and stamps a kept row with its identity. The bytes were never doubled — the Data Leaving rollup
// reads every row's interval and adds an interval once (#3235) — but the group's event count was.
//
// A row's identity is its header-keyed canonical JSON (column order does not matter) plus its
// occurrence, timed by the row's own Timestamp. Not the AutoIncId alone: two SRUM databases exported
// into one file both start at 1. Pure apart from the ledger call.

import { canonicalJson } from "./cloudRecordIdentity.js";
import type { CloudRecordIdentity } from "./cloudRecordIdentity.js";
import type { RecordVerdict } from "./cloudRecordStore.js";
import { createLineGate, stampLineRow, type LineRecordLedger } from "./lineRecordGate.js";
import { createLineIdentifier } from "./logRecordIdentity.js";
import type { MappedEvent } from "./siemImport.js";

type Row = Record<string, unknown>;

/** The ledger's verdict for every row of one SRUM CSV, by row index. */
export interface SrumRowGate {
  isDuplicate(index: number): boolean;
  /** How many rows the ledger already holds. */
  readonly duplicates: number;
  /** The kept row's event stamped with its record identity. */
  stamp(index: number, event: MappedEvent): MappedEvent;
}

/**
 * Classify the rows of one SRUM CSV. `rowAt` returns the header-keyed row, or null for a row the SRUM
 * profile does not map (no application) — such a row is never a record, so it is never counted as a
 * duplicate either. `timeOf` is the row's own time (its Timestamp column).
 */
export async function classifySrumRows(
  ledger: LineRecordLedger,
  count: number,
  rowAt: (index: number) => Row | null,
  timeOf: (row: Row) => string,
): Promise<SrumRowGate> {
  const identify = createLineIdentifier("srum-network");
  const verdicts = new Map<number, { verdict?: RecordVerdict; identity?: CloudRecordIdentity }>();
  const gate = createLineGate<number>(ledger, (index, verdict, identity) =>
    verdicts.set(index, { verdict, identity }),
  );
  for (let index = 0; index < count; index++) {
    const row = rowAt(index);
    if (!row) continue;
    gate.push(index, () => identify(canonicalJson(row), timeOf(row)));
    if (gate.full) await gate.drain();
  }
  await gate.drain();
  const duplicates = [...verdicts.values()].filter((v) => v.verdict === "duplicate").length;
  return {
    duplicates,
    isDuplicate: (index) => verdicts.get(index)?.verdict === "duplicate",
    stamp: (index, event) => {
      const v = verdicts.get(index);
      return stampLineRow(event, v?.verdict, v?.identity);
    },
  };
}
