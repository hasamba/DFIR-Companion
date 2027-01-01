import { basename, join } from "node:path";
import { performance } from "node:perf_hooks";
import { getServerLogger } from "../logging/serverLogger.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { ForensicEvent } from "./stateTypes.js";
import { caseSqliteWorker, entityFieldFilters, entityIndexName } from "./caseSqliteWorker.js";
import { INVESTIGATION_DB_FILENAME, type EntityPage, type EntityQuery } from "./stateStore.js";
import { superMigrateDue } from "./superMigrateGate.js";
import { DEFAULT_SUPER_MAX } from "./superTimelineCap.js";
import { SuperScanMemo } from "./superTimelineMemo.js";
import { readSuperWindowPage, type SuperWindowPage, type SuperWindowPageQuery } from "./superWindowPage.js";
import { abortError } from "./abortable.js";
import { trackedWork } from "./pendingWork.js";
import {
  TAGGER_AUTHOR_PREFIX,
  isTagTableLabels,
  SUPER_SORT_MAX_ROWS,
  SuperTimelineChangedError,
  type SuperSort,
  type SuperLabelMap,
  type SuperLabelSource,
  type SuperQuery,
  type SuperQueryResult,
} from "./superTimeline.js";
import { superRowMatcher } from "./superRowFilter.js";
import { LoadLimiter } from "./wholeCaseLoadLimit.js";
import { SET_ASIDE_NOTE_MARKERS, SET_ASIDE_REGISTRY_VERSION } from "./setAsideRows.js";
import { withoutAttackerRaise } from "./attackerAddressRaise.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { NO_EVICTION, openSuperEvictionHold, superEvictionsHeld } from "./superEvictionHold.js";
import type { SuperEviction } from "./superEvictionHold.js";
import { searchPrefilterPlan, type SearchPrefilterPlan } from "./searchFoldPrefilter.js";
import { MAX_QUERY_PAGE, candidateBatches, searchPrefilterQuery } from "./superTimelineScan.js";
import { eventsInBatches, superScanPages, type RawSuperScanRow } from "./superTimelineScan.js";
import { hostEvidencePages } from "./superTimelineHostScan.js";
import type { OperationalMetricsStore, QueryIndex } from "./operationalMetrics.js";

export { createSuperEvictionTally, mergeEvictions } from "./superEvictionHold.js";
export type { SuperEviction, SuperEvictionTally } from "./superEvictionHold.js";

const columnSorts = new LoadLimiter(1);

// Time ascending is the store's own order.
const isColumnSort = (sort: SuperSort | undefined): boolean =>
  !!sort && !(sort.column === "time" && sort.dir === "asc");

/** What the legacy migration skipped (#3185): which file, and a short reason with no file content. */
interface MigrateSuperResult {
  skipped?: { file: "events" | "labels"; reason: string }[];
}

// The super-timeline remains logically separate from the forensic timeline: it has a distinct
// entity kind, query API, labels, cap, and no path into synthesis. Sharing the case database is a
// storage detail that makes backup/restore/integrity atomic across both records.
//
// ORDERING (#932 item 12). Every read is event time ascending, and a row with NO time sorts after
// every dated row (the worker's sort sentinel is +MAX; the keyset cursor uses the same one). It used
// to be the reverse: an installed-apps table, which has no clock, was page one of every query and
// the first thing a time window returned. Undated rows stay inside a time window — they cannot be
// proven out of range — but after the dated ones.
//
// RETENTION. The cap bounds UNPROTECTED rows: at `max` unprotected rows it evicts in INSERTION
// order, so the super-timeline keeps the most recently imported `max` unprotected rows, whatever
// their event time, plus every protected row. It used to evict by event time with an undated row
// counting as the oldest, so an undated import was the first thing a case forgot; the opposite
// rank — undated as newest — would let undated rows fill the cap and evict every later dated row
// on arrival while still reporting it added. Insertion order privileges no class of row, and the
// analyst can re-import what it dropped. `append` returns the rows RETAINED after eviction.
//
// THREE TIERS, IN EVICTION ORDER (#1535). Insertion age decides WITHIN a tier, never across one:
//
//   1. Everything ordinary — any severity — oldest imported first. A Low-or-above row is here on
//      purpose: it was dual-written, so the forensic timeline still holds it and losing the raw
//      copy loses no evidence. An ordinary Info row is here too, and keeps exactly today's
//      behaviour: oldest out first, re-import to recover.
//   2. A row a NAMED rule deliberately graded Info — the collector footprint, first-party update
//      egress, a build-time window (analysis/setAsideRows.ts decides, from the row's own severity
//      and the stated reason in its description; no pass can pin anything, and `append` takes no
//      new argument from its callers). This is evidence the case set aside, not bulk telemetry,
//      and an Info row lives ONLY here, so it goes behind everything above.
//   3. Protected — starred or analyst-tagged (#958). Never evicted.
//
// Tier 2 is BOUNDED, and protection is not. A protected row does not count against the cap, so
// protection can only grow the store; a set-aside row does count, so a store whose cap had filled
// with them would put every newly imported ordinary row at the head of the order and evict it on
// arrival — the store would stop taking evidence. The tier therefore stops at the cap minus a tenth
// of it: 90,000 rows of priority and 10,000 rows of guaranteed forward progress at the default cap.
// Past that, the oldest set-aside rows evict with everything else.
//
// THIS IS AN ORDER, NOT A PROMISE. "Evicted last" is not "never evicted": a case big enough to
// exhaust the cap on tier 1 alone still loses tier-2 rows, and so does one whose set-aside rows
// fill the tier. The answer is still to re-import. What changed is that everything else goes first,
// and the cap now SAYS what it dropped, including how many of the rows it took were set aside
// (whether or not they still had the tier) —
// `appendReporting` returns it for the append that caused it, and `meta().evictedTotal` /
// `meta().lastEviction` are the case's durable record, including evictions caused by unstarring a
// row with no batched import open, which no import summary ever sees.
//
// A BATCHED IMPORT HOLDS ITS EVICTIONS UNTIL IT COMMITS (#2816). Its appends pass the run's
// rollback fence (`holdRowId`), and the cap then evicts only that run's own rows: what the case
// held before the run stays in place until `enforceCap` runs at the run's commit point. A run that
// fails and rolls back therefore leaves the store exactly as it found it. The cost is that the
// store can sit ABOVE the cap — by up to one cap of rows — while such a run is open; a second
// import's cap pass in that time evicts as usual. An analyst's star or tag releases no protection,
// so it evicts nothing (#3561). Nor does an unstar while the run is open (#3572): the run holds
// the case's evictions (`holdEvictions`, in memory like the fence) and its commit pass does them;
// after a rollback the store sits above the cap by the unstarred rows until the next cap pass.
//
// PROTECTION (#958). A row the analyst starred or tagged is protected and is never evicted. The
// relation (`super_protected`) lives in the case database beside the rows, is written only for a
// row that exists (a tag on an evicted or unknown id protects nothing and stores nothing), and is
// fed by TagsStore from analyst-authored event tags — never from the automatic tagger, whose tags
// can cover most rows. The legacy `super_labels` sidecar takes no part in it. Migration protects
// tagged legacy rows before the cap runs, and a tagged id that content-dedup drops hands its
// protection to the retained row with the same content. The tags file stays the authority: it is
// written and snapshotted apart from the database, so whenever it changed since the last sync
// (a restore, a crash between the two writes, a case indexed before #958) the worker re-derives
// the exact set from it. Releasing a row — by unstar or by that sync — enforces the cap at once,
// unless a batched import holds the case's evictions (#3572): then its commit pass does.
export { DEFAULT_SUPER_MAX };
export const DEFAULT_SUPER_QUERY_LIMIT = 500;
const SCAN_BATCH_SIZE = 1_000;
// A whole-store scan row, its event upgraded on read.
type SuperScanRow = RawSuperScanRow;

export interface SuperTimelineMeta {
  rows: number;
  generation: number;
  /**
   * The rows' content version (#1881): changes only when a row is inserted, rewritten or deleted.
   * "" only from a store that has none yet.
   */
  version: string;
  /** Distinct host spellings as stored, up to the limit asked for (none when `hosts: 0`). */
  hosts: string[];
  hostsTruncated: boolean;
  /** Rows this case has lost to the cap, over its whole life and from every path. */
  evictedTotal: number;
  /** The last one, with the time it happened. Null when the cap has never evicted anything. */
  lastEviction: (SuperEviction & { at: string }) | null;
}

/** `appendReporting`'s result: the retained count `append` returns, plus what the cap dropped. */
export interface SuperAppendResult {
  retained: number;
  evicted: SuperEviction;
  /** Only when asked (#2619): rows content-deduped onto a stored row the forensic timeline lacks. */
  relinkCandidates?: SuperRelinkCandidate[];
}

/** An incoming row (`id`) that content-deduped onto a stored row (`storedId`) of another id. */
export interface SuperRelinkCandidate {
  id: string;
  storedId: string;
}

/** Move the stored row `fromId` onto the forensic id `toId`, taking the forensic row's grade. */
export interface SuperRelink {
  fromId: string;
  toId: string;
  severity: string;
}

const throwIfAborted = (signal: AbortSignal | undefined): void => {
  if (signal?.aborted) throw abortError();
};

export class SuperTimelineStore {
  private readonly scanMemo: SuperScanMemo;

  constructor(
    private readonly cases: CaseStore,
    readonly max: number = DEFAULT_SUPER_MAX,
    private readonly operationalMetrics?: OperationalMetricsStore,
  ) {
    this.scanMemo = new SuperScanMemo(() => this.cases.casesRoot);
  }

  private recordQuery(index: QueryIndex, startedAt: number, rows: number): void {
    void this.operationalMetrics?.record({
      type: "query",
      operation: "super_timeline",
      index,
      durationMs: Math.max(0, performance.now() - startedAt),
      rows: Math.max(0, Math.floor(rows)),
    });
  }

  private databasePath(caseId: string): string {
    return join(this.cases.stateDir(caseId), INVESTIGATION_DB_FILENAME);
  }

  private eventsPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), "super-timeline.json");
  }

  private labelsPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), "super-timeline-labels.json");
  }

  // TagsStore's old side file: the worker migrates it into the case's tag table (#1874) before it
  // reads that table for protection.
  private tagsPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), "tags.json");
  }

  // #2129: a READ op first, so a settled case's reads never post a writer op (the pool counts every
  // writer op as a write, which moves the case read revision). migrateSuper only when one is due.
  // #3572: the protection re-derive evicts nothing while a batched import holds the case's
  // evictions, or for the commit pass (`noCap`), whose own cap pass right after reports it. The hold
  // is read as the write is posted: the writer is FIFO, so a write posted before the run opened its
  // hold runs before the run's fence is read, and one posted after it sees the hold.
  private async ensureMigrated(caseId: string, noCap = false): Promise<void> {
    const message = {
      dbPath: this.databasePath(caseId),
      eventsPath: this.eventsPath(caseId),
      labelsPath: this.labelsPath(caseId),
      tagsPath: this.tagsPath(caseId),
      excludeAuthorPrefix: TAGGER_AUTHOR_PREFIX,
      max: this.max,
      setAsideMarkers: SET_ASIDE_NOTE_MARKERS,
      setAsideVersion: SET_ASIDE_REGISTRY_VERSION,
    };
    if (!(await superMigrateDue(message))) return; // #3902: never due in a preview of a fresh case
    const result = await caseSqliteWorker.request<MigrateSuperResult | undefined>({
      ...message,
      held: noCap || this.held(caseId),
      op: "migrateSuper",
    });
    // #3185: once — the migration sets its marker either way, so this path does not run again.
    for (const { file, reason } of result?.skipped ?? []) {
      const name = basename(file === "labels" ? message.labelsPath : message.eventsPath);
      getServerLogger().warn(
        `[super-timeline] ${caseId}: legacy ${name} could not be migrated (${reason}) — the raw record starts without it; the file is left in the case's state folder`,
        { caseId },
      );
    }
  }

  /**
   * Unchanged for every caller: the rows RETAINED after eviction. A caller that also wants to
   * report what the cap dropped uses `appendReporting` and gets both from the one call — the
   * numbers must come out of the same atomic write, never out of a "last append" side channel that
   * a concurrent append for the same case could overwrite first.
   */
  async append(caseId: string, events: ForensicEvent[]): Promise<number> {
    return (await this.appendReporting(caseId, events)).retained;
  }

  async appendReporting(
    caseId: string,
    events: ForensicEvent[],
    opts: { relinkCandidates?: boolean; /** #2816: see RETENTION above. */ holdRowId?: number } = {},
  ): Promise<SuperAppendResult> {
    const asked = opts.relinkCandidates === true;
    if (!events.length)
      return { retained: 0, evicted: { ...NO_EVICTION }, ...(asked ? { relinkCandidates: [] } : {}) };
    await this.ensureMigrated(caseId);
    const result = await caseSqliteWorker.request<SuperAppendResult>({
      op: "appendSuper",
      dbPath: this.databasePath(caseId),
      events: events.map(withoutAttackerRaise).map(upgradeForensicEvent), // #4029: own grades
      max: this.max,
      setAsideMarkers: SET_ASIDE_NOTE_MARKERS,
      relinkCandidates: asked,
      ...(opts.holdRowId !== undefined ? { holdRowId: opts.holdRowId } : {}),
    });
    return {
      retained: result?.retained ?? 0,
      evicted: result?.evicted ?? { ...NO_EVICTION },
      ...(asked ? { relinkCandidates: result?.relinkCandidates ?? [] } : {}),
    };
  }

  /**
   * One plain cap pass (#2816): the commit step of a batched import whose appends held their
   * evictions. Returns what it dropped; the case's durable eviction record gets it too.
   */
  async enforceCap(caseId: string): Promise<SuperEviction> {
    await this.ensureMigrated(caseId, true);
    const evicted = await caseSqliteWorker.request<SuperEviction>({
      op: "capSuper",
      dbPath: this.databasePath(caseId),
      max: this.max,
    });
    return evicted ?? { ...NO_EVICTION };
  }

  /**
   * #2816 — how many of a committed batched run's forensic rows the store does not hold and would
   * insert if offered again: the rows the run's cap passes dropped that the import's settle puts
   * back. `fence` and `importBatchId` are the run's rollback handle.
   */
  async missingOfRun(caseId: string, fence: number, importBatchId: string): Promise<number> {
    await this.ensureMigrated(caseId);
    const missing = await caseSqliteWorker.request<number>({
      op: "superMissingOfRun",
      dbPath: this.databasePath(caseId),
      afterRowId: fence,
      importBatchId,
    });
    return Number(missing) || 0;
  }

  /**
   * #2619 — after an import Undo and a re-import, move each stored row onto the id the forensic
   * timeline now holds for it, so the raw record shows it as Promoted. The worker re-checks every
   * link (old id not in the forensic timeline, new id in it and not already stored); the row keeps
   * its content, and its tags, labels and star move with it. Returns the count rewritten.
   */
  async relink(caseId: string, links: readonly SuperRelink[]): Promise<number> {
    if (!links.length) return 0;
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<number>({
      op: "relinkSuper",
      dbPath: this.databasePath(caseId),
      links: [...links],
      setAsideMarkers: SET_ASIDE_NOTE_MARKERS,
    });
  }

  /**
   * Rewrite rows the store already holds, by id, once the case learned a hostname rename (#1508):
   * the payload, the host facet and the content key follow together. Ids the store does not hold
   * are skipped; returns the count rewritten. The caller hands in rows already re-homed
   * (analysis/hostRenameCarry.ts rehomeEvents) — this store knows nothing about the ledger.
   */
  async rehome(caseId: string, events: ForensicEvent[]): Promise<number> {
    if (!events.length) return 0;
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<number>({
      op: "rehomeSuper",
      dbPath: this.databasePath(caseId),
      events: events.map(withoutAttackerRaise).map(upgradeForensicEvent), // #4029: own grades
      setAsideMarkers: SET_ASIDE_NOTE_MARKERS,
    });
  }

  /**
   * A live collection's summary rebuild (#2482): drop the rows of its previous build — ids of shape
   * `<prefix><16 hex>` — that the rebuild does not keep, from this store AND the forensic timeline
   * (one case database), in one transaction. Never matches a page row.
   */
  async dropSummaryRows(
    caseId: string,
    prefix: string,
    keepIds: readonly string[],
  ): Promise<{ forensic: number; super: number }> {
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<{ forensic: number; super: number }>({
      op: "dropSummaryRows",
      dbPath: this.databasePath(caseId),
      prefix,
      keepIds: [...keepIds],
    });
  }

  /**
   * Filter, facet, and paginate. Facets keep their semantics (time-window only, independent of
   * origin/label selection) on both paths below.
   *
   * Without a text filter the count, the facets and the page come straight from SQL over the
   * columns the writer projects (querySuper, #1429): nothing is parsed but the page's own rows.
   * A text filter (search, excludeText) keeps its exact row-by-row JS predicates, so it still
   * scans — in fixed-size index-served pages now, linear in the store, never quadratic — but a
   * search reads only the SQL prefilter's candidates (#2069; see queryText).
   *
   * `labels` is a caller-built map or, since #2070, the case's tag table read in SQL — the route no
   * longer loads every tag (tens of thousands of tagger tags) to build a map for one page.
   */
  async query(caseId: string, q: SuperQuery = {}, labels?: SuperLabelSource): Promise<SuperQueryResult> {
    const startedAt = performance.now();
    throwIfAborted(q.signal); // #3551: a client already gone starts no read
    await this.ensureMigrated(caseId);
    throwIfAborted(q.signal);
    // One column sort at a time: it holds one of the server's two read workers for seconds.
    if (isColumnSort(q.sort))
      return columnSorts.run(() => this.answer(caseId, q, labels, startedAt), q.signal);
    return this.answer(caseId, q, labels, startedAt);
  }

  private async answer(
    caseId: string,
    q: SuperQuery,
    labels: SuperLabelSource | undefined,
    startedAt: number,
  ): Promise<SuperQueryResult> {
    const offset = Math.max(0, Math.floor(q.offset ?? 0));
    const requestedLimit = q.limit == null ? DEFAULT_SUPER_QUERY_LIMIT : Math.max(0, Math.floor(q.limit));
    const limit = Math.min(requestedLimit, MAX_QUERY_PAGE);
    if (!q.search && !q.excludeText?.length) {
      const { result } = await this.querySql(
        caseId,
        {
          from: q.from,
          to: q.to,
          origins: q.origins ?? [],
          exclude: q.exclude ?? [],
          excludeHosts: q.excludeHosts ?? [],
          labels: q.labels ?? [],
          excludeLabels: q.excludeLabels ?? [],
          taggedOnly: q.taggedOnly === true,
          starred: q.starred === true,
          offset,
          limit,
          sort: q.sort,
          version: q.version,
          sortMax: q.sortCap ?? SUPER_SORT_MAX_ROWS,
        },
        labels,
      );
      const events = result.events.map(upgradeForensicEvent);
      this.recordQuery(q.from || q.to ? "timestamp" : "ordinal", startedAt, events.length);
      return { ...result, events };
    }
    const result = await this.queryText(caseId, q, labels, offset, limit);
    this.recordQuery(q.from || q.to ? "timestamp" : "ordinal", startedAt, result.events.length);
    return result;
  }

  /** Rows per origin over the whole store, sorted by origin (#2217, the Sigma coverage card). */
  async originCounts(caseId: string): Promise<{ origin: string; events: number }[]> {
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<{ origin: string; events: number }[]>({
      op: "superOriginCounts",
      dbPath: this.databasePath(caseId),
    });
  }

  /**
   * One querySuper call with its label source. The tag-table source is read inside the worker;
   * when that table cannot answer yet (tags.json not migrated) the worker says so, and the call is
   * repeated with the source's fallback map — the pre-#2070 path. Returns the source that actually
   * answered, so a scan that follows reads labels the same way.
   */
  private async querySql(
    caseId: string,
    query: Record<string, unknown>,
    labels: SuperLabelSource | undefined,
  ): Promise<{ result: SuperQueryResult; labels: SuperLabelSource | undefined }> {
    const send = (source: SuperLabelSource | undefined) =>
      caseSqliteWorker.request<SuperQueryResult & { tagTableMissing?: true }>({
        op: "querySuper",
        dbPath: this.databasePath(caseId),
        query: isTagTableLabels(source)
          ? { ...query, labelsFromTags: true, tagsPath: this.tagsPath(caseId) }
          : { ...query, labelMap: source ?? {} },
      });
    const first = await send(labels);
    if (!first.tagTableMissing) return { result: first, labels };
    const fallback: SuperLabelMap =
      isTagTableLabels(labels) && labels.fallback ? await labels.fallback() : {};
    return { result: await send(fallback), labels: fallback };
  }

  /**
   * The text-filter path of query(). Every row-level predicate is the JS one, exactly as before.
   * A search narrows the rows read to the #1914 prefilter's candidates (#2069): before, every row
   * in the window was parsed and upgraded — ~5 s at 70k rows, match or no match. excludeText alone
   * has no sound prefilter (it keeps the rows that do NOT match), so it still reads every row. The
   * facets are window-wide whatever the filters, so they can no longer fall out of the rows read:
   * they come from SQL (querySuper with no page), the same answer the indexed path gives. With the
   * tag-table source each scanned row carries its own event-tag labels (#2070).
   */
  private async queryText(
    caseId: string,
    q: SuperQuery,
    source: SuperLabelSource | undefined,
    offset: number,
    limit: number,
  ): Promise<SuperQueryResult> {
    const { result: facets, labels: answered } = await this.querySql(
      caseId,
      { from: q.from, to: q.to, offset: 0, limit: 0 },
      source,
    );
    throwIfAborted(q.signal);
    if (isColumnSort(q.sort) && q.version && q.version !== facets.version)
      return { ...facets, events: [], total: 0, sortStale: true };
    const fromTags = isTagTableLabels(answered);
    const labelMap = fromTags ? undefined : answered;
    const plan = q.search ? searchPrefilterPlan(q.search.toLowerCase()) : null;
    const matches = superRowMatcher(q, labelMap);
    const events: ForensicEvent[] = [];
    const sortCap = q.sortCap ?? SUPER_SORT_MAX_ROWS;
    const sortIds: string[] | null = isColumnSort(q.sort) ? [] : null;
    let total = 0;
    const ceiling = sortIds ? undefined : q.countCeiling;
    let lowerBound = false;

    const time = { from: q.from, to: q.to };
    for await (const row of this.scan(caseId, time, SCAN_BATCH_SIZE, plan, fromTags, q.signal)) {
      if (!matches(row)) continue;
      if (total >= offset && events.length < limit) events.push(row.event);
      if (sortIds && sortIds.length <= sortCap) sortIds.push(row.event.id);
      total++;
      // A broad term matches every row, so the exact count is what costs (#2069). Past the
      // caller's ceiling with the page full, stop: breaking ends the scan generator, and no further
      // worker page is requested. Without a ceiling the count stays exact.
      if (ceiling !== undefined && total > ceiling && events.length >= limit) {
        lowerBound = true;
        break;
      }
    }
    const { origins, hosts, labelsAvailable } = facets;
    const answer = { events, total, origins, hosts, labelsAvailable, version: facets.version };
    if (sortIds && total > sortCap) return { ...answer, sortRefused: true };
    if (sortIds) return { ...answer, ...(await this.sortedByIds(caseId, q, sortIds, offset, limit, facets)) };
    if (!lowerBound) return answer;
    // One match PAST the ceiling makes a floor, as in forensicSearch: exactly the ceiling is exact.
    // A page read beyond the ceiling floors at the rows actually reached.
    const floor = Math.max(ceiling ?? 0, offset + events.length);
    return { ...answer, total: floor, totalIsLowerBound: true };
  }

  /** One page of the text search's matches, ordered by the same SQL as every other sorted page. */
  private async sortedByIds(
    caseId: string,
    q: SuperQuery,
    sortIds: string[],
    offset: number,
    limit: number,
    scanned: SuperQueryResult,
  ): Promise<Pick<SuperQueryResult, "events" | "version" | "sortStale">> {
    const query = { sortIds, sort: q.sort, sortMax: sortIds.length, offset, limit };
    const { result } = await this.querySql(caseId, query, undefined);
    if (q.version && result.version !== scanned.version)
      return { events: [], version: result.version, sortStale: true };
    return { events: result.events.map(upgradeForensicEvent), version: scanned.version };
  }

  /** Every row the question matches, in time order, a batch at a time (#4389, the column CSV). */
  async *matching(caseId: string, q: SuperQuery, source?: SuperLabelSource): AsyncGenerator<ForensicEvent> {
    await this.ensureMigrated(caseId);
    const { version } = await this.meta(caseId);
    const window = { from: q.from, to: q.to, offset: 0, limit: 0 };
    const { labels: answered } = await this.querySql(caseId, window, source);
    const fromTags = isTagTableLabels(answered);
    const matches = superRowMatcher(q, fromTags ? undefined : answered);
    const plan = q.search ? searchPrefilterPlan(q.search.toLowerCase()) : null;
    for await (const row of this.scan(caseId, q, SCAN_BATCH_SIZE, plan, fromTags, q.signal))
      if (matches(row)) yield row.event;
    if ((await this.meta(caseId)).version !== version) throw new SuperTimelineChangedError();
  }

  async get(caseId: string, id: string): Promise<ForensicEvent | null> {
    return (await this.getMany(caseId, [id]))[0] ?? null;
  }

  /** `get` for many ids in one read; an id the store does not hold is left out. */
  async getMany(caseId: string, ids: readonly string[]): Promise<ForensicEvent[]> {
    await this.ensureMigrated(caseId);
    const events = await caseSqliteWorker.request<ForensicEvent[]>({
      op: "getSuperMany",
      dbPath: this.databasePath(caseId),
      ids,
    });
    return events.map(upgradeForensicEvent);
  }

  /**
   * Typed-workbench read path. It shares the normalized entity indexes with the forensic timeline,
   * but keeps the dataset kind explicit so a caller can never accidentally cross the synthesis seam.
   */
  async queryIndexed(caseId: string, query: EntityQuery = {}): Promise<EntityPage<ForensicEvent>> {
    const startedAt = performance.now();
    await this.ensureMigrated(caseId);
    const page = await caseSqliteWorker.requestBuildingIndex<{
      entities: ForensicEvent[];
      nextCursor: number | null;
      total: number;
    }>({
      op: "queryEntities",
      dbPath: this.databasePath(caseId),
      kind: "superTimeline",
      query: {
        afterOrdinal: query.cursor,
        limit: query.limit ?? DEFAULT_SUPER_QUERY_LIMIT,
        from: query.from,
        to: query.to,
        ...entityFieldFilters(query), // host, source and the #3470 Hunt fields
        severity: query.severity,
        entityId: query.entityId,
        indexName: entityIndexName(query),
        indexValue: query.ioc ?? query.technique,
        includeTotal: query.includeTotal,
      },
    });
    const result = {
      ...page,
      entities: page.entities.map(upgradeForensicEvent),
    };
    const index: QueryIndex = query.ioc
      ? "ioc"
      : query.technique
        ? "technique"
        : query.entityId
          ? "entity"
          : query.host || query.huntHost
            ? "host"
            : query.source || query.huntSource
              ? "source"
              : query.severity
                ? "severity"
                : query.from || query.to
                  ? "timestamp"
                  : "ordinal";
    this.recordQuery(index, startedAt, result.entities.length);
    return result;
  }

  // The bounded whole-timeline read (#1444). `pick` sees every event once, in scan order, and
  // only what it returns is kept — a projection, a match, or nothing — so the working set is the
  // consumer's RESULT, never the case. A capped case is 900k events and ~5.6 GB materialized; the
  // whole-array `all()` this replaces took the server down twice per import on such a case. There
  // is deliberately no way to get the full array back from this store.
  async collect<T>(
    caseId: string,
    pick: (event: ForensicEvent) => T | undefined,
    batchSize = SCAN_BATCH_SIZE,
    signal?: AbortSignal,
  ): Promise<T[]> {
    // Tracked so admission control holds the request's slot until the scan settles, and checked once
    // per batch so a departed client stops it: leaving the `for await` ends the page reads (#2128).
    return trackedWork(async () => {
      const out: T[] = [];
      for await (const batch of this.eventBatches(caseId, batchSize)) {
        if (signal?.aborted) throw abortError();
        for (const event of batch) {
          const kept = pick(event);
          if (kept !== undefined) out.push(kept);
        }
      }
      return out;
    });
  }

  /**
   * `reduce` over every row, reused until the rows change (#1881, superTimelineMemo.ts). `name`
   * tells results apart; the value is shared, so callers must not mutate it. `cacheable` refuses to
   * hold a result too large to keep (it is still returned).
   */
  async memoizeScan<T>(
    caseId: string,
    name: string,
    reduce: (batches: AsyncIterable<ForensicEvent[]>) => Promise<T>,
    opts: { cacheable?: (value: T) => boolean; rows?: "hostEvidence" } = {}, // rows: fewer fields
  ): Promise<T> {
    // Tracked like collect (#2128), but never cancelled: the result is shared by every caller.
    return trackedWork(() =>
      this.scanMemo.get(
        caseId,
        name,
        async () => (await this.meta(caseId)).version,
        () => reduce(opts.rows ? this.hostEvidenceBatches(caseId) : this.eventBatches(caseId)),
        opts.cacheable,
      ),
    );
  }

  async *eventBatches(caseId: string, batchSize = SCAN_BATCH_SIZE): AsyncGenerator<ForensicEvent[]> {
    await this.ensureMigrated(caseId);
    yield* eventsInBatches(this.scan(caseId, {}, batchSize), batchSize);
  }

  /** Every row with only the fields the host-scope evidence counts (superTimelineHostScan.ts). */
  async *hostEvidenceBatches(caseId: string): AsyncGenerator<ForensicEvent[]> {
    await this.ensureMigrated(caseId);
    yield* hostEvidencePages(this.databasePath(caseId)) as AsyncGenerator<ForensicEvent[]>;
  }

  // Legacy label sidecar. False when the row is not in the store — nothing is written for it.
  async setLabels(caseId: string, eventId: string, labels: string[]): Promise<boolean> {
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<boolean>({
      op: "setSuperLabels",
      dbPath: this.databasePath(caseId),
      eventId,
      labels,
    });
  }

  // Exempt one row from the cap. False when the row is not in the store (unknown, or already
  // evicted): the relation never names a row that is not there, so the caller learns the tag it is
  // syncing points at nothing.
  async protect(caseId: string, eventId: string): Promise<boolean> {
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<boolean>({
      op: "protectSuper",
      dbPath: this.databasePath(caseId),
      eventId,
    });
  }

  // While a batched import holds its evictions (#3572) the release evicts nothing: the import's
  // commit cap pass does it, and a rollback finds every row the case held before the run.
  async unprotect(caseId: string, eventId: string): Promise<void> {
    await this.ensureMigrated(caseId);
    await caseSqliteWorker.request<void>({
      op: "unprotectSuper",
      dbPath: this.databasePath(caseId),
      eventId,
      max: this.held(caseId) ? Number.MAX_SAFE_INTEGER : this.max, // read as posted: see ensureMigrated
    });
  }

  /** #3572: hold the case's analyst-driven evictions for an open batched import (see RETENTION). */
  holdEvictions(caseId: string): () => void {
    return openSuperEvictionHold(this.databasePath(caseId));
  }

  private held(caseId: string): boolean {
    return superEvictionsHeld(this.databasePath(caseId));
  }

  /**
   * The store's row count, mutation generation and distinct host spellings as stored — for a
   * reader that must say whether the store changed under it and which spellings to query (#969).
   * Index-only in the worker; never decodes a payload.
   */
  /** The retention cap this store enforces. */
  get cap(): number {
    return this.max;
  }

  async meta(caseId: string, opts: { hosts?: number } = {}): Promise<SuperTimelineMeta> {
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<SuperTimelineMeta>({
      op: "superMeta",
      dbPath: this.databasePath(caseId),
      hosts: opts.hosts ?? 0,
    });
  }

  /**
   * Time-bounded raw rows for an analyst-initiated, ephemeral read (ARCHITECTURE.md, the
   * remediation-check exception, #969): every row in [from, to] in store order, undated rows
   * included (the caller counts and skips them), stopping after `budget` rows read.
   */
  async *scanWindow(
    caseId: string,
    time: { from: string; to: string },
    budget: number,
  ): AsyncGenerator<ForensicEvent> {
    await this.ensureMigrated(caseId);
    let read = 0;
    for await (const row of this.scan(caseId, time)) {
      if (read >= budget) return;
      read += 1;
      yield row.event;
    }
  }

  /** The second look's lean, keyset read of a window (#3345): see superWindowPage.ts. */
  async windowPage(caseId: string, q: SuperWindowPageQuery): Promise<SuperWindowPage> {
    await this.ensureMigrated(caseId);
    return readSuperWindowPage(this.databasePath(caseId), q);
  }

  async protectedIds(caseId: string): Promise<string[]> {
    await this.ensureMigrated(caseId);
    return caseSqliteWorker.request<string[]>({
      op: "listSuperProtected",
      dbPath: this.databasePath(caseId),
    });
  }

  /**
   * eventBatches' own batches, minus rows whose STORED JSON cannot hold `term` (#3507): the search
   * prefilter (searchFoldPrefilter.ts) runs inside each page, so batch edges stay where
   * eventBatches puts them. Text only a read-time upgrade adds is not seen, so `term` must be a
   * value the row stores (a login host). A superset — a caller must still test each row exactly.
   */
  async *eventBatchesWithText(caseId: string, term: string, signal?: AbortSignal) {
    await this.ensureMigrated(caseId);
    const plan = searchPrefilterPlan(term.toLowerCase());
    const query = { ...searchPrefilterQuery(plan), searchInsidePage: true, searchStoredOnly: true };
    yield* candidateBatches(
      superScanPages(this.databasePath(caseId), query, SCAN_BATCH_SIZE, signal),
      SCAN_BATCH_SIZE,
    );
  }

  private async *scan(
    caseId: string,
    time: { from?: string; to?: string },
    batchSize = SCAN_BATCH_SIZE,
    search: SearchPrefilterPlan | null = null,
    tagLabels = false,
    signal?: AbortSignal,
  ): AsyncGenerator<SuperScanRow> {
    const query = { from: time.from, to: time.to, tagLabels, ...searchPrefilterQuery(search) };
    for await (const page of superScanPages(this.databasePath(caseId), query, batchSize, signal))
      for (const row of page.rows) yield { ...row, event: upgradeForensicEvent(row.event) };
  }
}
