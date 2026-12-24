// Per-case, disk-backed cloud-record ledger and provenance relation (#2301).
//
// Two jobs, one store, both in the case SQLite database (INVESTIGATION_DB_FILENAME) through
// caseSqliteWorker's generic kind-based entities table — the same approach authObservationStore.ts
// and superTimelineStore.ts take, so no new table, migration or storage dependency:
//
//  1. Dedup ledger (kind "cloudRecord"): every record identity (cloudRecordIdentity.ts) a cloud
//     import kept, with its payload hash. `classify()` answers, BEFORE aggregation, whether each
//     record of a batch is new, a duplicate (same id, same payload — skipped), or a conflict (same
//     id, different payload — kept and flagged). `commit()` records the kept ones only after the
//     import's merge saved, so a failed import never marks its records as seen.
//  2. Provenance relation (kind "cloudRecordMember"): aggregated event group → member records, so
//     an event that stands for a million source records carries a bounded list of references plus
//     a count, and the analyst pages through the rest (`pageMembers`).
//
// The API is batch-shaped on purpose (#2303's streaming import calls it once per batch). Internal
// bookkeeping: never read by AI. Domain analysis/ingest, the tier of its sibling authObservationStore.

import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { INVESTIGATION_DB_FILENAME } from "./stateStore.js";
import type { CloudRecordIdentity } from "./cloudRecordIdentity.js";

export type RecordVerdict = "new" | "duplicate" | "conflict";

export interface RecordVerdicts {
  verdicts: RecordVerdict[]; // one per identity, same order
  duplicates: number;
  conflicts: number;
}

export interface SourceRecordMember {
  group: string; // the aggregated event's sourceRecords.group
  ref: string; // the member record's identity key
  payloadHash?: string; // which payload under that key (two differ on a conflict)
  locator?: string; // where the record sits in its upload, e.g. "record:12"
}

export interface SourceRecordPage {
  members: Array<{ ref: string; locator?: string }>;
  next: number | null; // pass as `after` for the next page; null on the last page
  total: number;
}

const LEDGER_KIND = "cloudRecord";
const BATCH_KIND = "cloudRecordBatch"; // one ownership row per committed batch (caseSqliteWorkerCloud.ts)
// entityRows/appendEntities each build one JSON array per call — chunked like authObservationStore.
const CHUNK_SIZE = 5_000;

interface LedgerRow {
  id: string;
  payloadHash: string;
  importBatch?: string;
}

function chunks<T>(items: readonly T[]): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += CHUNK_SIZE) out.push(items.slice(i, i + CHUNK_SIZE));
  return out;
}

/** The verdict for each identity given the payload hashes already known per key. Pure. */
export function verdictsFor(
  identities: readonly CloudRecordIdentity[],
  known: ReadonlyMap<string, ReadonlySet<string>>,
): RecordVerdicts {
  const seen = new Map<string, Set<string>>();
  let duplicates = 0;
  let conflicts = 0;
  const verdicts = identities.map((id): RecordVerdict => {
    const hashes = new Set([...(known.get(id.key) ?? []), ...(seen.get(id.key) ?? [])]);
    seen.set(id.key, new Set([...(seen.get(id.key) ?? []), id.payloadHash]));
    if (hashes.has(id.payloadHash)) {
      duplicates++;
      return "duplicate";
    }
    if (hashes.size) {
      conflicts++;
      return "conflict";
    }
    return "new";
  });
  return { verdicts, duplicates, conflicts };
}

// The stored file name inside an undo checkpoint label ("m365 (0003_m365.json)" → "0003_m365.json").
function storedNameOf(checkpointLabel: string): string {
  return /\(([^()]+)\)$/.exec(checkpointLabel)?.[1] ?? checkpointLabel;
}

/**
 * Whether the import an undo checkpoint label names committed any record-ledger batch (#3370).
 * Every "push an undo step?" gate asks this alongside its time+text diff: a row that differs from
 * an existing one only by its ledger group is invisible to that diff, yet the import's batch must
 * still get a step, or Undo takes back the import before it and the batch is never forgotten.
 * Read-only. Best-effort: a failed read answers false, leaving the diff to decide as before.
 */
export async function importHasLedgerBatches(
  store: Pick<CloudRecordStore, "claimBatches"> | undefined,
  caseId: string,
  checkpointLabel: string,
  alsoLabels: readonly string[] = [],
): Promise<boolean> {
  if (!store) return false;
  try {
    return (await store.claimBatches(caseId, checkpointLabel, alsoLabels)).length > 0;
  } catch (err) {
    getServerLogger().warn(
      `[import-undo] could not read the record-ledger batches of "${checkpointLabel}" (${String(err)})`,
      { caseId },
    );
    return false;
  }
}

// #4071: batches of a failed import whose switch-off did not save, per case database. No read of the
// ledger is trusted until it does (classify). Module-level: every CloudRecordStore of the process.
const unforgotten = new Map<string, Set<string>>();

export class CloudRecordStore {
  constructor(private readonly cases: CaseStore) {}

  /**
   * The ledger batches the import an undo checkpoint label names committed. Read from the batch
   * rows each ledger commit writes in the SAME transaction as its ledger rows (#2301), so every
   * committed row is claimable whatever failed after it. Only batches that are on are returned:
   * an off batch is a dead or undone attempt's (#4063, #4084).
   */
  async claimBatches(
    caseId: string,
    checkpointLabel: string,
    alsoLabels: readonly string[] = [], // a drop-folder batch's files (#2540)
  ): Promise<string[]> {
    return caseSqliteWorker.request<string[]>({
      op: "cloudBatchesForLabels",
      dbPath: this.databasePath(caseId),
      labels: [...new Set([checkpointLabel, storedNameOf(checkpointLabel), ...alsoLabels])],
    });
  }

  /** Undo forgets a checkpoint's batches (false); Redo remembers them again (true). */
  async setBatchesActive(caseId: string, batches: string[], active: boolean): Promise<void> {
    await caseSqliteWorker.request<number>({
      op: "cloudBatchesSetInactive",
      dbPath: this.databasePath(caseId),
      batches,
      inactive: !active,
    });
  }

  /**
   * Switches off the batches a failed or cancelled import committed, so its records are not "seen"
   * (#4071). When that does not save, the batches are remembered and it rejects.
   */
  async forgetFailedAttempt(caseId: string, batches: string[]): Promise<void> {
    const dbPath = this.databasePath(caseId);
    try {
      await this.setBatchesActive(caseId, batches, false);
    } catch (err) {
      unforgotten.set(dbPath, new Set([...(unforgotten.get(dbPath) ?? []), ...batches]));
      throw err;
    }
  }

  // Before a ledger read: tries the switch-offs that did not save. Refuses the import when they still
  // do not, because the read would drop records the case has no rows for as duplicates.
  private async forgetLeftovers(caseId: string): Promise<void> {
    const dbPath = this.databasePath(caseId);
    const batches = unforgotten.get(dbPath);
    if (!batches) return;
    try {
      await this.setBatchesActive(caseId, [...batches], false);
    } catch (err) {
      throw new Error(
        "An earlier import of this case failed and its records are still on the duplicate list; " +
          `removing them failed again (${(err as Error)?.message ?? String(err)}). Nothing was imported. ` +
          "Fix the cause (for example a full disk) and import again.",
        { cause: err },
      );
    }
    unforgotten.delete(dbPath);
  }

  /**
   * Which of these ledger batches (import id prefixes) committed any ledger row, forgotten or not
   * (#3778). Read from the batch rows the first ledger chunk writes in its own transaction. Read-only.
   */
  async committedBatches(caseId: string, batches: readonly string[]): Promise<Set<string>> {
    const found = new Set<string>();
    for (const ids of chunks([...new Set(batches)])) {
      const rows = await caseSqliteWorker.request<Array<{ entity: { id: string } }>>({
        op: "entityRows",
        dbPath: this.databasePath(caseId),
        kind: BATCH_KIND,
        ids,
      });
      for (const { entity } of rows) found.add(entity.id);
    }
    return found;
  }

  private databasePath(caseId: string): string {
    return join(this.cases.stateDir(caseId), INVESTIGATION_DB_FILENAME);
  }

  private async knownHashes(caseId: string, keys: readonly string[]): Promise<Map<string, Set<string>>> {
    const known = new Map<string, Set<string>>();
    const dbPath = this.databasePath(caseId);
    // A batch an Undo forgot holds no records the case still has (#2301).
    const inactive = new Set(
      await caseSqliteWorker.request<string[]>({ op: "cloudInactiveBatches", dbPath }),
    );
    for (const ids of chunks([...new Set(keys)])) {
      const rows = await caseSqliteWorker.request<Array<{ entity: LedgerRow }>>({
        op: "entityRows",
        dbPath,
        kind: LEDGER_KIND,
        ids,
      });
      for (const { entity } of rows)
        if (!entity.importBatch || !inactive.has(entity.importBatch))
          known.set(entity.id, new Set([...(known.get(entity.id) ?? []), entity.payloadHash]));
    }
    return known;
  }

  /** Classifies a batch against the ledger AND against itself (a record twice in one file). Read-only. */
  async classify(
    caseId: string,
    identities: readonly CloudRecordIdentity[],
    // A drop batch's merge hold (#3676): what its earlier files kept, committed once the hold saves.
    pending?: ReadonlyMap<string, ReadonlySet<string>>,
  ): Promise<RecordVerdicts> {
    if (!identities.length) return { verdicts: [], duplicates: 0, conflicts: 0 };
    await this.forgetLeftovers(caseId);
    const known = await this.knownHashes(
      caseId,
      identities.map((i) => i.key),
    );
    for (const key of new Set(identities.map((i) => i.key))) {
      const held = pending?.get(key);
      if (held) known.set(key, new Set([...(known.get(key) ?? []), ...held]));
    }
    return verdictsFor(identities, known);
  }

  /**
   * Records every identity the import kept (verdict new or conflict) that the ledger does not hold
   * yet, stamped with the import batch. Call after the import's merge saved. Returns rows written.
   * Each chunk writes its rows and the batch's ownership row (under `importLabel`, the import's
   * stored file name) in one transaction, so a later failure never leaves an unclaimable row.
   */
  async commit(
    caseId: string,
    identities: readonly CloudRecordIdentity[],
    verdicts: readonly RecordVerdict[],
    importBatch: string,
    importLabel: string = importBatch,
  ): Promise<number> {
    const kept = identities.filter((_, i) => verdicts[i] !== "duplicate");
    if (!kept.length) return 0;
    const known = await this.knownHashes(
      caseId,
      kept.map((k) => k.key),
    );
    const unique = new Map<string, CloudRecordIdentity>();
    for (const id of kept) {
      if (!known.get(id.key)?.has(id.payloadHash)) unique.set(`${id.key}\n${id.payloadHash}`, id);
    }
    const dbPath = this.databasePath(caseId);
    let added = 0;
    for (const batch of chunks([...unique.values()])) {
      const entities = batch.map((id) => ({
        id: id.key,
        payloadHash: id.payloadHash,
        ...(id.hashIdentified ? { hashIdentified: true } : {}),
        importBatch,
      }));
      added += await caseSqliteWorker.request<number>({
        op: "cloudLedgerAppend",
        dbPath,
        entities,
        batch: importBatch,
        label: importLabel,
      });
    }
    return added;
  }

  /**
   * Appends group → member rows. The group key is stored in the indexed host column (`asset`).
   * A member the group already holds (same ref and payload hash) is skipped, so a crash replay of a
   * streamed page never lists it twice (#2339). Returns rows written.
   */
  async recordMembers(caseId: string, members: readonly SourceRecordMember[]): Promise<number> {
    const dbPath = this.databasePath(caseId);
    let added = 0;
    for (const batch of chunks(members)) {
      const entities = batch.map((m) => ({
        asset: m.group,
        ref: m.ref,
        ...(m.payloadHash ? { payloadHash: m.payloadHash } : {}),
        ...(m.locator ? { locator: m.locator } : {}),
      }));
      added += await caseSqliteWorker.request<number>({ op: "cloudMembersAppend", dbPath, entities });
    }
    return added;
  }

  /** One page of a group's member records, in the order they were recorded. */
  async pageMembers(
    caseId: string,
    group: string,
    page: { after?: number; limit?: number } = {},
  ): Promise<SourceRecordPage> {
    return caseSqliteWorker.request<SourceRecordPage>({
      op: "cloudMembersPage",
      dbPath: this.databasePath(caseId),
      group,
      afterRowId: page.after ?? 0,
      limit: page.limit,
    });
  }
}
