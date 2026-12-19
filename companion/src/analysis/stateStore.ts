import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { beforeWholeCaseBuild, wholeCaseLoads, type WholeCaseLoadOptions } from "./wholeCaseLoadLimit.js";
import type { CaseStore } from "../storage/caseStore.js";
import { isStringTooLongError } from "../storage/boundedRead.js";
import { missingInReadOnlyScope, readOnlyStateOverlay } from "../storage/readOnlyScope.js";
import { caseSqliteWorker, entityFieldFilters, entityIndexName } from "./caseSqliteWorker.js";
import type { HuntFieldFilters } from "./caseSqliteWorkerHuntFields.js";
import { requestIocCandidates } from "./iocCandidatesRequest.js";
import { type ForensicEvent, type InvestigationState, emptyState } from "./stateTypes.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { withStringIocValues } from "./iocValueCoerce.js";
import type { OperationalMetricsStore, QueryIndex, QueryOperation } from "./operationalMetrics.js";
import { IocJournalReader, type IocOutline } from "./iocJournal.js";
import { asStateLoadCorruption, readingStateStore } from "./stateLoadCorrupt.js";
import { parseForensicPage, type WorkerForensicPage } from "./forensicPagePayloads.js";
import { loadStatePaged } from "./stateLoadPaged.js";
import { objectSave, shippedSave, storedForm, type FullSave, type SavedFull } from "./stateStoreShip.js";
import {
  EMPTY_OUTLINE,
  type ForensicOutline,
  type ForensicRow,
  type ForensicRowStore,
  type JournalEntry,
  type RowWriteResult,
} from "./forensicRows.js";
import type {
  MergeApplyPlan,
  MergeIndexRecord,
  MergeSnapshot,
  MergeStoredRow,
} from "./caseSqliteWorkerMerge.js";
import type {
  FactCandidate,
  FactsFingerprint,
  FactsFingerprintV3,
  KeyFieldsRow,
  PendingFactRow,
  RowFactRecord,
} from "./caseSqliteWorkerFacts.js";

export const INVESTIGATION_DB_FILENAME = "investigation.sqlite";
const LEGACY_STATE_FILENAME = "investigation.json";
const DEFAULT_QUERY_LIMIT = 500;

export interface StateStoreDeps {
  readFile?: (path: string) => Promise<string>;
  operationalMetrics?: OperationalMetricsStore;
}

export interface EntityQuery extends HuntFieldFilters {
  cursor?: number;
  limit?: number;
  from?: string;
  to?: string;
  host?: string;
  source?: string;
  severity?: string;
  ioc?: string;
  iocIncludesText?: boolean; // #3456: Hunt `ioc=` also matches indicators named in the text
  technique?: string;
  entityId?: string;
  /**
   * SQL LIKE pattern matched against the raw stored JSON payload — a cheap PREFILTER, not a search
   * (#928). It carries no opinion about which fields are searchable: that belongs to the analysis
   * layer, and analysis/forensicSearch.ts applies the real predicate to the rows this returns.
   * Deliberately not a bare term, so nothing can mistake a payload substring hit for a match.
   */
  searchLike?: string;
  /** Prefilter on; apart from `searchLike` since LIKE folds ASCII only. See searchFoldPrefilter.ts. */
  searchPrefilter?: boolean;
  /** #1914: the fold-prefilter fields searchFoldPrefilter.ts plans (fold characters, needle, restamp). */
  searchFoldChars?: readonly string[];
  searchFoldNeedle?: string;
  searchEdgeObserved?: boolean;
  searchStoredOnly?: boolean; // #3739: the value is stored text; skip rows only a read-time upgrade adds
  /** Internal/export optimization: skip the full matching-row count when only cursor batches matter. */
  includeTotal?: boolean;
}

export interface EntityPage<T> {
  entities: T[];
  /**
   * Row ordinals parallel to `entities`. A caller that post-filters a page (analysis/forensicSearch)
   * has to resume from the row it stopped on, and the ordinal is a column — it is not inside the
   * event, so it cannot be recovered afterwards.
   */
  ordinals?: number[];
  nextCursor: number | null;
  total: number;
  /**
   * `total` stopped at a ceiling rather than counting every match, so it is a floor, not a count
   * (analysis/forensicSearch.ts). Render it as "10,000+"; presenting it as a total would be a
   * number the case does not support.
   */
  totalIsLowerBound?: boolean;
}

/**
 * Persistence contract used by the analysis pipeline and routes. The full-state methods preserve
 * the existing API while indexed consumers can page the forensic timeline without materializing
 * the case. New mutations should prefer narrower methods as they are introduced.
 */
export interface InvestigationStateStorage {
  load(caseId: string): Promise<InvestigationState>;
  loadOverview(caseId: string): Promise<InvestigationState>;
  save(state: InvestigationState): Promise<void>;
  queryForensicTimeline(caseId: string, query?: EntityQuery): Promise<EntityPage<ForensicEvent>>;
  appendForensicEvents(caseId: string, events: readonly ForensicEvent[]): Promise<number>;
  /** The case database's rollback fence before a bulk run (#1480); 0 when the case has no database yet. */
  importRowIdMark(caseId: string): Promise<number>;
  /**
   * Remove the rows one bulk run appended above its fence, by the run's `importBatchId`, for the
   * kinds named — both timelines in one transaction (#1480).
   */
  rollbackImportBatch(
    caseId: string,
    afterRowId: number,
    importBatchId: string,
    kinds: readonly ImportRollbackKind[],
  ): Promise<Record<ImportRollbackKind, ImportRollback>>;
  hasForensicEventIds(caseId: string, ids: readonly string[]): Promise<Set<string>>;
  forensicTimelineBatches(
    caseId: string,
    query?: Omit<EntityQuery, "cursor">,
  ): AsyncGenerator<ForensicEvent[]>;
  iocProvenanceCandidates(
    caseId: string,
    keys: readonly string[],
    ids: readonly string[],
  ): Promise<IocProvenanceCandidates>;
  integrityCheck(caseId: string): Promise<{ ok: boolean; message: string }>;
}

/**
 * The rows the worker's FTS term index names for a set of IOC keys plus every authoritative
 * `extractedFrom` id (#1452): forensic rows in ordinal order, super rows in the streaming order,
 * so the provenance builders see them exactly as the streaming path fed them.
 */
/** What a bulk-run rollback removed for one kind (#1480): the row count and the ids, for the tags written to them. */
export interface ImportRollback {
  deleted: number;
  ids: string[];
}
export type ImportRollbackKind = "forensicTimeline" | "superTimeline";

export interface IocProvenanceCandidates {
  forensic: ForensicEvent[];
  super: ForensicEvent[];
  /** Distinct rows fetched — for logs and tests. */
  candidates: number;
}

const NO_IOC_CANDIDATES: IocProvenanceCandidates = { forensic: [], super: [], candidates: 0 };

function queryIndex(query: EntityQuery): QueryIndex {
  if (query.ioc) return "ioc";
  if (query.technique) return "technique";
  if (query.entityId) return "entity";
  if (query.host || query.huntHost) return "host";
  if (query.source || query.huntSource) return "source";
  if (query.severity) return "severity";
  if (query.from || query.to) return "timestamp";
  return "ordinal";
}

type WorkerRow = { rowId: number; version: number; entity: ForensicEvent };
const toForensicRow = (row: WorkerRow): ForensicRow => ({
  rowId: row.rowId,
  version: row.version,
  event: upgradeForensicEvent(row.entity),
});
export { storedForm }; // stateStoreShip.ts

/** Which forensic rows mergeRows reads (analysis/caseSqliteWorkerMerge.ts). */
export type MergeRowSelect = (
  | { rowIds: readonly number[] }
  | { ids: readonly string[] }
  | { keys: readonly string[] }
  | { flagMask: number }
  | { clampYear: number }
  | { earliestCloudAudit: true }
  | { earliestAws: true }
) & { excludeRowIds?: readonly number[] };

/** What captureImportBaseline reads in one transaction (analysis/importBaseline.ts). */
export interface CapturedBaseline {
  overview: InvestigationState;
  outline: ForensicOutline;
  /** With a facts stamp: forensic rows whose facts were unknown at capture; null = every row. */
  unfresh?: number[] | null;
  /** With a facts stamp: the highest row id at capture (readImportJournal's fence). */
  fence?: number;
  /** With a facts stamp: the IOCs as ids in order; the overview's IOC list is then empty (#1874). */
  iocOutline?: IocOutline;
}

export class StateStore implements InvestigationStateStorage, ForensicRowStore {
  /** #1874: the import journal's IOC side (analysis/iocJournal.ts). */
  readonly iocJournal = new IocJournalReader((caseId) => this.databasePath(caseId));
  private readonly readLegacyFile: (path: string) => Promise<string>;
  private readonly hasInjectedReader: boolean;
  private readonly operationalMetrics?: OperationalMetricsStore;

  // onRetry remains in the stable constructor signature for server/tests. SQLite transactions use
  // their own busy handling inside the worker, so atomic-rename retry reporting no longer applies.
  constructor(
    private readonly cases: CaseStore,
    private readonly onRetry?: (caseId: string, retries: number) => void,
    deps: StateStoreDeps = {},
  ) {
    this.hasInjectedReader = deps.readFile !== undefined;
    this.readLegacyFile = deps.readFile ?? ((path) => readFile(path, "utf8"));
    this.operationalMetrics = deps.operationalMetrics;
  }

  /** The cases root this store reads (per-case in-memory state keys on its generations, #1866). */
  get casesRoot(): string {
    return this.cases.casesRoot;
  }

  private recordQuery(operation: QueryOperation, index: QueryIndex, startedAt: number, rows: number): void {
    void this.operationalMetrics?.record({
      type: "query",
      operation,
      index,
      durationMs: Math.max(0, performance.now() - startedAt),
      rows: Math.max(0, Math.floor(rows)),
    });
  }

  databasePath(caseId: string): string {
    return join(this.cases.stateDir(caseId), INVESTIGATION_DB_FILENAME);
  }

  private legacyPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), LEGACY_STATE_FILENAME);
  }

  private ensureMigrated(caseId: string): Promise<boolean> {
    return this.migrateIfNeeded(caseId).catch((err: unknown) => {
      // A legacy JSON case above V8's max string size: name recovery, never a half-migrated database.
      if (isStringTooLongError(err)) throw this.legacyTooLargeError(caseId);
      throw asStateLoadCorruption(err, caseId, "migrate"); // #2783: a damaged file names case + file
    });
  }

  private async migrateIfNeeded(caseId: string): Promise<boolean> {
    const dbPath = this.databasePath(caseId);
    if (await caseSqliteWorker.request<boolean>({ op: "stateExists", dbPath })) return true;

    // Injected reader: a failure-test seam that parses on the caller thread; production migrates in the worker.
    if (this.hasInjectedReader) {
      try {
        const parsed = JSON.parse(
          await this.readLegacyFile(this.legacyPath(caseId)),
        ) as Partial<InvestigationState>;
        await this.save({ ...emptyState(caseId), ...parsed, caseId });
        return true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return false;
        throw err;
      }
    }
    if (await missingInReadOnlyScope(this.legacyPath(caseId))) return false; // #3867: no legacy JSON
    return caseSqliteWorker.request<boolean>({
      op: "migrateState",
      dbPath,
      jsonPath: this.legacyPath(caseId),
    });
  }

  private legacyTooLargeError(caseId: string): Error {
    return new Error(
      `case "${caseId}" cannot be opened: its legacy state is too large to load for migration. ` +
        `${this.legacyPath(caseId)} has passed V8's ` +
        `~512 MB max string length. The original JSON case is still untouched and no partial SQLite ` +
        `migration is authoritative. Restore the newest backup below that size, open it once to ` +
        `complete migration, and then continue in the indexed store.`,
    );
  }

  async load(caseId: string, opts: WholeCaseLoadOptions = {}): Promise<InvestigationState> {
    await beforeWholeCaseBuild(); // #3625: a read admitted on the warm charge waits for memory here
    const staged = readOnlyStateOverlay()?.get(caseId); // an AI preview's own promotion (#2491)
    if (staged) return staged as InvestigationState;
    // #1915: capped across the process; see WholeCaseLoadOptions for slimCanonical and signal.
    return wholeCaseLoads.run(() => this.loadState(caseId, [], opts.slimCanonical === true), opts.signal);
  }

  async loadOverview(caseId: string): Promise<InvestigationState> {
    return this.loadState(caseId, ["forensicTimeline"]);
  }

  /** Each distinct forensic host (as stored, untrimmed) in the order of its first row. */
  async forensicHostsInOrder(caseId: string): Promise<string[]> {
    if (!(await this.ensureMigrated(caseId))) return [];
    return caseSqliteWorker.request<string[]>({
      op: "forensicHostsInOrder",
      dbPath: this.databasePath(caseId),
    });
  }

  /** The overview with an empty IOC list, for a caller that reads none of it (#1874: the settle's rename ledger). */
  async loadOverviewWithoutIocs(caseId: string): Promise<InvestigationState> {
    return this.loadState(caseId, ["forensicTimeline", "iocs"]);
  }

  private async loadState(caseId: string, excluded: string[], slim = false): Promise<InvestigationState> {
    const startedAt = performance.now();
    if (!(await this.ensureMigrated(caseId))) return emptyState(caseId);
    // #3660: a whole-case load reads its forensic rows in pages; an overview load is one small reply.
    const dbPath = this.databasePath(caseId);
    const parsed = await readingStateStore(
      caseId,
      !excluded.includes("forensicTimeline")
        ? loadStatePaged(dbPath, excluded, slim)
        : caseSqliteWorker.request<Partial<InvestigationState> | null>({
            op: "loadState",
            dbPath,
            excludedKinds: excluded,
            slimCanonical: slim,
          }),
    );
    if (parsed?.caseId && parsed.caseId !== caseId) {
      await caseSqliteWorker.request<void>({
        op: "setStateCaseId",
        dbPath: this.databasePath(caseId),
        caseId,
      });
    }
    // The forensic rows are already upgraded (stateLoadPaged.ts); an overview read has none.
    const state = withStringIocValues({ ...emptyState(caseId), ...(parsed ?? {}), caseId });
    this.recordQuery("state_load", "entity", startedAt, state.forensicTimeline.length);
    return state;
  }

  async save(state: InvestigationState): Promise<void> {
    const overlay = readOnlyStateOverlay(); // inside an AI preview: held in memory, never written
    if (overlay) return void overlay.set(state.caseId, state);
    await this.saveFull(state);
  }

  /**
   * save(), returning the merge generation as the save left it; `unsettleMerge` also marks the merge
   * index unsettled in the same transaction (the importer merge's full save: saveFullForMerge).
   */
  async saveFull(state: InvestigationState, unsettleMerge = false): Promise<number> {
    const startedAt = performance.now();
    return (await this.postFull(objectSave(state), unsettleMerge, startedAt)).generation;
  }

  /** saveFull for the importer merge (#3676): the rows go as JSON text, built in slices. */
  async saveFullForMerge(state: InvestigationState, unsettleMerge = false): Promise<SavedFull> {
    const startedAt = performance.now();
    return this.postFull(await shippedSave(state), unsettleMerge, startedAt);
  }

  private async postFull(save: FullSave, unsettleMerge: boolean, startedAt: number): Promise<SavedFull> {
    const { state, forensicRows, count } = save;
    const dbPath = this.databasePath(state.caseId);
    const message = { op: "saveState", dbPath, state, unsettleMerge };
    const generation = await caseSqliteWorker.request<number>(
      forensicRows ? { ...message, forensicRows } : message,
    );
    this.recordQuery("state_save", "entity", startedAt, count);
    void this.onRetry;
    return { generation, payloads: forensicRows?.payloads };
  }

  async queryForensicTimeline(caseId: string, query: EntityQuery = {}): Promise<EntityPage<ForensicEvent>> {
    const startedAt = performance.now();
    await this.ensureMigrated(caseId);
    const indexValue = query.ioc ?? query.technique;
    const page = await caseSqliteWorker.requestBuildingIndex<WorkerForensicPage<ForensicEvent>>({
      op: "queryEntities",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
      query: {
        afterOrdinal: query.cursor,
        limit: query.limit ?? DEFAULT_QUERY_LIMIT,
        from: query.from,
        to: query.to,
        ...entityFieldFilters(query), // host, source and the #3470 Hunt fields
        severity: query.severity,
        entityId: query.entityId,
        indexName: entityIndexName(query),
        indexValue,
        searchLike: query.searchLike,
        searchPrefilter: query.searchPrefilter,
        searchFoldChars: query.searchFoldChars,
        searchFoldNeedle: query.searchFoldNeedle,
        searchEdgeObserved: query.searchEdgeObserved,
        searchStoredOnly: query.searchStoredOnly,
        includeTotal: query.includeTotal,
        rawPayloads: true, // #3560: the rows' stored JSON text, parsed on this thread
      },
    });
    const parsed = parseForensicPage(page);
    const result = { ...parsed, entities: parsed.entities.map(upgradeForensicEvent) };
    this.recordQuery("forensic_timeline", queryIndex(query), startedAt, result.entities.length);
    return result;
  }

  async appendForensicEvents(caseId: string, events: readonly ForensicEvent[]): Promise<number> {
    if (!events.length) return 0;
    const startedAt = performance.now();
    if (!(await this.ensureMigrated(caseId))) {
      await this.save(emptyState(caseId));
    }
    const appended = await caseSqliteWorker.request<number>({
      op: "appendEntities",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
      entities: events.map(upgradeForensicEvent),
    });
    this.recordQuery("event_append", "entity", startedAt, appended);
    return appended;
  }

  async importRowIdMark(caseId: string): Promise<number> {
    await this.ensureMigrated(caseId); // #2829: no saved state is not no rows — super-only runs save none
    return caseSqliteWorker.request<number>({ op: "entityRowIdMark", dbPath: this.databasePath(caseId) });
  }

  // The super-timeline shares this database: one transaction covers both kinds, and a case with no
  // saved state still has rows to remove (#2829). Rows its migration added carry no batch id: kept.
  async rollbackImportBatch(
    caseId: string,
    afterRowId: number,
    importBatchId: string,
    kinds: readonly ImportRollbackKind[],
  ): Promise<Record<ImportRollbackKind, ImportRollback>> {
    const empty = { forensicTimeline: { deleted: 0, ids: [] }, superTimeline: { deleted: 0, ids: [] } };
    if (!kinds.length) return empty;
    await this.ensureMigrated(caseId); // migrates a legacy case; the worker copes with no database
    const startedAt = performance.now();
    const out = await caseSqliteWorker.request<Partial<Record<ImportRollbackKind, ImportRollback>>>({
      op: "rollbackImportBatch",
      dbPath: this.databasePath(caseId),
      kinds: [...kinds],
      afterRowId,
      importBatchId,
    });
    const result = { ...empty, ...out };
    this.recordQuery(
      "event_rollback",
      "entity",
      startedAt,
      result.forensicTimeline.deleted + result.superTimeline.deleted,
    );
    return result;
  }

  async hasForensicEventIds(caseId: string, ids: readonly string[]): Promise<Set<string>> {
    if (!ids.length || !(await this.ensureMigrated(caseId))) return new Set();
    const found = await caseSqliteWorker.request<string[]>({
      op: "hasEntityIds",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
      ids: [...ids],
    });
    return new Set(found);
  }

  async *forensicTimelineBatches(
    caseId: string,
    query: Omit<EntityQuery, "cursor"> = {},
  ): AsyncGenerator<ForensicEvent[]> {
    let cursor: number | null = null;
    do {
      const page = await this.queryForensicTimeline(caseId, {
        ...query,
        cursor: cursor ?? undefined,
        includeTotal: false,
      });
      if (page.entities.length) yield page.entities;
      cursor = page.nextCursor;
    } while (cursor !== null);
  }

  // ── #1874: targeted row access for an import's settle phase (analysis/caseSqliteWorkerRows.ts) ──

  /** Save every field but the forensic timeline, which is left exactly as stored. */
  async saveOverview(state: InvestigationState): Promise<void> {
    await caseSqliteWorker.request<void>({
      op: "saveState",
      dbPath: this.databasePath(state.caseId),
      state: { ...state, forensicTimeline: [] },
      excludedKinds: ["forensicTimeline"],
    });
  }

  /** The forensic timeline's ids and row ids in order, plus (unless `withKeys` is false) its diff keys. */
  async forensicOutline(caseId: string, withKeys = true): Promise<ForensicOutline> {
    if (!(await this.ensureMigrated(caseId))) return { ...EMPTY_OUTLINE };
    const outline = await caseSqliteWorker.request<ForensicOutline | null>({
      op: "forensicOutline",
      dbPath: this.databasePath(caseId),
      withKeys,
    });
    return outline ?? { ...EMPTY_OUTLINE };
  }

  /**
   * The import section's snapshot: overview + outline, read in the same transaction that arms the
   * import journal under `token`. Null when the case has no state yet.
   */
  async captureImportBaseline(
    caseId: string,
    token: string,
    factsStamp?: string,
  ): Promise<CapturedBaseline | null> {
    if (!(await this.ensureMigrated(caseId))) return null;
    const got = await caseSqliteWorker.request<{
      overview: Partial<InvestigationState> | null;
      outline: ForensicOutline;
      unfresh?: number[] | null;
      fence?: number;
      iocOutline?: IocOutline;
    } | null>({ op: "captureImportBaseline", dbPath: this.databasePath(caseId), token, factsStamp });
    if (!got) return null;
    const overview = { ...emptyState(caseId), ...(got.overview ?? {}), caseId };
    return got.unfresh === undefined
      ? { overview, outline: got.outline }
      : {
          overview,
          outline: got.outline,
          unfresh: got.unfresh,
          fence: got.fence,
          iocOutline: got.iocOutline,
        };
  }

  // ── #1874: per-row facts (analysis/caseSqliteWorkerFacts.ts; computed by analysis/rowFacts.ts) ──

  private async factsRequest<T>(
    caseId: string,
    op: string,
    args: Record<string, unknown>,
    none: T,
  ): Promise<T> {
    if (!(await this.ensureMigrated(caseId))) return none;
    return caseSqliteWorker.request<T>({ op, dbPath: this.databasePath(caseId), ...args });
  }

  factsPending(caseId: string, stamp: string, limit: number): Promise<PendingFactRow[]> {
    return this.factsRequest(caseId, "factsPending", { stamp, limit }, []);
  }

  factsWrite(caseId: string, stamp: string, rows: readonly RowFactRecord[]): Promise<number> {
    return rows.length
      ? this.factsRequest(caseId, "factsWrite", { stamp, rows: [...rows] }, 0)
      : Promise.resolve(0);
  }

  factsFingerprint(caseId: string, stamp: string): Promise<FactsFingerprint | null> {
    return this.factsRequest(caseId, "factsFingerprint", { stamp }, null);
  }

  /** #1887: the case's kept investigation-state/v3 LtHash sums (analysis/analysisRunSnapshot.ts). */
  factsFingerprintV3(caseId: string, stamp: string): Promise<FactsFingerprintV3 | null> {
    return this.factsRequest(caseId, "factsFingerprintV3", { stamp }, null);
  }

  factsCandidates(caseId: string, stamp: string, mode: "deob" | "nsrl"): Promise<FactCandidate[]> {
    return this.factsRequest(caseId, "factsCandidates", { stamp, mode }, []);
  }

  forensicKeyFields(caseId: string, rowIds: readonly number[]): Promise<KeyFieldsRow[]> {
    return rowIds.length
      ? this.factsRequest(caseId, "forensicKeyFields", { rowIds: [...rowIds] }, [])
      : Promise.resolve([]);
  }

  /** Null when the facts' stamp is not `stamp` (none of them is trusted). */
  factsKeyHolders(
    caseId: string,
    stamp: string,
    keys: readonly string[],
    exclude: readonly number[],
  ): Promise<KeyFieldsRow[] | null> {
    return this.factsRequest(
      caseId,
      "factsKeyHolders",
      { stamp, keys: [...keys], exclude: [...exclude] },
      [],
    );
  }

  /**
   * The journaled pre-images, or null when `token` no longer holds the journal. With `fence`, only
   * rows at or below it (the baseline's row ids; above it are rows the import inserted).
   */
  async readImportJournal(caseId: string, token: string, fence?: number): Promise<JournalEntry[] | null> {
    const rows = await caseSqliteWorker.request<
      { rowId: number; entityId: string | null; payload: ForensicEvent }[] | null
    >({ op: "readImportJournal", dbPath: this.databasePath(caseId), token, fence });
    return rows
      ? rows.map((r) => ({ rowId: r.rowId, entityId: r.entityId, event: upgradeForensicEvent(r.payload) }))
      : null;
  }

  async disarmImportJournal(caseId: string, token: string): Promise<void> {
    await caseSqliteWorker.request<boolean>({
      op: "disarmImportJournal",
      dbPath: this.databasePath(caseId),
      token,
    });
  }

  async forensicRowsById(caseId: string, ids: readonly string[]): Promise<ForensicRow[]> {
    if (!ids.length || !(await this.ensureMigrated(caseId))) return [];
    const rows = await caseSqliteWorker.request<WorkerRow[]>({
      op: "entityRows",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
      ids: [...ids],
    });
    return rows.map(toForensicRow);
  }

  async forensicRowsByRowId(caseId: string, rowIds: readonly number[]): Promise<ForensicRow[]> {
    if (!rowIds.length || !(await this.ensureMigrated(caseId))) return [];
    const rows = await caseSqliteWorker.request<WorkerRow[]>({
      op: "entityRows",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
      rowIds: [...rowIds],
    });
    return rows.map(toForensicRow);
  }

  async forensicRowsOutsideSeverities(caseId: string, keep: readonly string[]): Promise<ForensicRow[]> {
    if (!(await this.ensureMigrated(caseId))) return [];
    const rows = await caseSqliteWorker.request<WorkerRow[]>({
      op: "forensicRowsOutsideSeverities",
      dbPath: this.databasePath(caseId),
      keep: [...keep],
    });
    return rows.map(toForensicRow);
  }

  async forensicHosts(caseId: string): Promise<string[]> {
    if (!(await this.ensureMigrated(caseId))) return [];
    return caseSqliteWorker.request<string[]>({
      op: "distinctHosts",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
    });
  }

  async updateForensicRows(caseId: string, rows: readonly ForensicRow[]): Promise<RowWriteResult> {
    if (!rows.length) return { updated: 0, missing: [], conflicts: [] };
    const startedAt = performance.now();
    const result = await caseSqliteWorker.request<RowWriteResult>({
      op: "updateEntityRows",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
      rows: rows.map((r) => ({ rowId: r.rowId, version: r.version, entity: storedForm(r.event) })),
    });
    this.recordQuery("event_update", "entity", startedAt, result.updated);
    return result;
  }

  async deleteForensicRows(caseId: string, rowIds: readonly number[]): Promise<number> {
    if (!rowIds.length) return 0;
    const startedAt = performance.now();
    const deleted = await caseSqliteWorker.request<number>({
      op: "deleteEntityRows",
      dbPath: this.databasePath(caseId),
      kind: "forensicTimeline",
      rowIds: [...rowIds],
    });
    this.recordQuery("event_delete", "entity", startedAt, deleted);
    return deleted;
  }

  async patchStateMeta(caseId: string, patch: Record<string, unknown>): Promise<void> {
    await caseSqliteWorker.request<boolean>({
      op: "patchStateMeta",
      dbPath: this.databasePath(caseId),
      patch,
    });
  }

  // `keys` are already trimmed + lowercased and at least 3 characters long — the caller filters.
  async iocProvenanceCandidates(
    caseId: string,
    keys: readonly string[],
    ids: readonly string[],
  ): Promise<IocProvenanceCandidates> {
    if (!(await this.ensureMigrated(caseId))) return { ...NO_IOC_CANDIDATES };
    const found = await requestIocCandidates<ForensicEvent>(this.databasePath(caseId), keys, ids);
    return {
      forensic: found.forensic.map(upgradeForensicEvent),
      super: found.super.map(upgradeForensicEvent),
      candidates: found.candidates,
    };
  }

  // ── #1874: the incremental importer merge (analysis/incrementalMerge.ts) ──

  /** The case metadata and every array but the forensic timeline and the IOCs. */
  async loadMergeOverview(caseId: string): Promise<InvestigationState> {
    return this.loadState(caseId, ["forensicTimeline", "iocs"]);
  }

  async mergeSnapshot(caseId: string): Promise<MergeSnapshot | null> {
    if (!(await this.ensureMigrated(caseId))) return null;
    return caseSqliteWorker.request<MergeSnapshot | null>({
      op: "mergeSnapshot",
      dbPath: this.databasePath(caseId),
    });
  }

  async mergeRows(caseId: string, select: MergeRowSelect): Promise<MergeStoredRow[]> {
    return caseSqliteWorker.request<MergeStoredRow[]>({
      op: "mergeRows",
      dbPath: this.databasePath(caseId),
      select,
    });
  }

  async mergeIdCounts(caseId: string, ids: readonly string[]): Promise<Record<string, number>> {
    if (!ids.length) return {};
    return caseSqliteWorker.request({
      op: "mergeIdCounts",
      dbPath: this.databasePath(caseId),
      ids: [...ids],
    });
  }

  async mergeIocCandidates(
    caseId: string,
    lowered: readonly string[],
    aliasIds: readonly string[],
  ): Promise<{ rows: MergeStoredRow[]; nextSeq: number }> {
    return caseSqliteWorker.request({
      op: "mergeIocCandidates",
      dbPath: this.databasePath(caseId),
      lowered: [...lowered],
      aliasIds: [...aliasIds],
    });
  }

  async mergeIocsCiting(caseId: string, eventIds: readonly string[]): Promise<MergeStoredRow[]> {
    if (!eventIds.length) return [];
    return caseSqliteWorker.request({
      op: "mergeIocsCiting",
      dbPath: this.databasePath(caseId),
      eventIds: [...eventIds],
    });
  }

  async mergeApply(
    caseId: string,
    plan: MergeApplyPlan,
  ): Promise<{ inserted: number; deleted: number; moved: number }> {
    const startedAt = performance.now();
    const out = await caseSqliteWorker.request<{ inserted: number; deleted: number; moved: number }>({
      op: "mergeApply",
      dbPath: this.databasePath(caseId),
      plan,
    });
    this.recordQuery("state_save", "entity", startedAt, plan.forensic.placed.length);
    return out;
  }

  async mergeStalePositions(
    caseId: string,
    stamp: string,
  ): Promise<{ generation: number; rowCount: number; positions: number[] } | null> {
    return caseSqliteWorker.request({ op: "mergeStalePositions", dbPath: this.databasePath(caseId), stamp });
  }

  async mergeIndexWrite(
    caseId: string,
    generation: number,
    entries: { position: number; index: MergeIndexRecord & { clean: boolean } }[],
    meta: { stamp: string; stable: boolean },
  ): Promise<number> {
    return caseSqliteWorker.request({
      op: "mergeIndexWrite",
      dbPath: this.databasePath(caseId),
      generation,
      entries,
      meta,
    });
  }

  async integrityCheck(caseId: string): Promise<{ ok: boolean; message: string }> {
    return caseSqliteWorker.request({
      op: "integrity",
      dbPath: this.databasePath(caseId),
    });
  }
}
