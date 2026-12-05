// The parse-loop half of log-record dedup for the streaming line importers (#3294): FortiGate,
// PAN-OS, Cisco ASA and syslog. The cloud importers hold every record before they parse and take
// one verdict per record index (cloudRecordGate.ts); these importers stream line by line, so a line
// is mapped, buffered with its identity, and folded into the aggregator only once a batch of
// LINE_GATE_BATCH records has been classified against the case's ledger — in file order, so the
// aggregator sees exactly the order it would see without a ledger.
//
// Without a ledger (minimal/test wirings, the sync parse helpers) a line folds at once with no
// verdict, which is the pre-#3294 behaviour byte for byte.

import type { MappedEvent } from "./siemImport.js";
import type { CloudRecordIdentity } from "./cloudRecordIdentity.js";
import type { RecordVerdict } from "./cloudRecordStore.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import { gateRows } from "./cloudRecordGate.js";

/** What a gated line importer receives from the ingest layer (ingest/logRecordIngest.ts). */
export interface LineRecordLedger {
  classify(identities: readonly CloudRecordIdentity[]): Promise<readonly RecordVerdict[]>;
  provenance: AggregateProvenance;
}

// The ledger's own read chunk (cloudRecordStore.ts CHUNK_SIZE): one classify per 5,000 records.
export const LINE_GATE_BATCH = 5_000;

export type LineFold<T> = (item: T, verdict?: RecordVerdict, identity?: CloudRecordIdentity) => void;

export interface LineGate<T> {
  /** Buffer one mapped record. `identify` is called now, in file order (occurrences are ordered). */
  push(item: T, identify: () => CloudRecordIdentity): void;
  /** True once a full batch waits: the caller awaits drain() before the next line. */
  readonly full: boolean;
  /** Classify the buffered records and fold them in order. */
  drain(): Promise<void>;
}

export function createLineGate<T>(ledger: LineRecordLedger | undefined, fold: LineFold<T>): LineGate<T> {
  let buffer: Array<{ item: T; identity: CloudRecordIdentity }> = [];
  return {
    push(item, identify) {
      if (!ledger) return fold(item);
      buffer.push({ item, identity: identify() });
    },
    get full() {
      return buffer.length >= LINE_GATE_BATCH;
    },
    async drain() {
      if (!ledger || !buffer.length) return;
      const batch = buffer;
      buffer = [];
      const verdicts = await ledger.classify(batch.map((b) => b.identity));
      batch.forEach((b, i) => fold(b.item, verdicts[i], b.identity));
    },
  };
}

/**
 * Whole-file importers (#3361): a parser that has read every record before it aggregates runs them
 * through the same gate, in file order and LINE_GATE_BATCH at a time. `map` is called only for a record
 * the case does not hold yet (so a duplicate feeds no IOC sink) and may return null for a record it
 * cannot map; each kept row is stamped with its identity. Without a ledger every record maps at once
 * with no verdict — the ungated parse. `duplicates` counts the records the ledger skipped.
 */
export async function gateMappedRecords<T>(
  ledger: LineRecordLedger | undefined,
  records: Iterable<T>,
  identify: (record: T) => CloudRecordIdentity,
  map: (record: T) => MappedEvent | null,
): Promise<{ rows: MappedEvent[]; duplicates: number }> {
  const rows: MappedEvent[] = [];
  let duplicates = 0;
  const gate = createLineGate<T>(ledger, (record, verdict, identity) => {
    if (verdict === "duplicate") return void duplicates++;
    const row = map(record);
    if (row) rows.push(stampLineRow(row, verdict, identity));
  });
  for (const record of records) {
    gate.push(record, () => identify(record));
    if (gate.full) await gate.drain();
  }
  await gate.drain();
  return { rows, duplicates };
}

/**
 * One kept row stamped with its record identity (provenance, and the conflict flag and key split a
 * conflicting record gets) — the cloud gate's own stamping, for a single row. Without a verdict the
 * row is returned unchanged.
 */
export function stampLineRow(
  row: MappedEvent,
  verdict: RecordVerdict | undefined,
  identity: CloudRecordIdentity | undefined,
): MappedEvent {
  if (!verdict || !identity || verdict === "duplicate") return row;
  return gateRows({ identities: [identity], verdicts: [verdict] }, 0, [row])[0] ?? row;
}
