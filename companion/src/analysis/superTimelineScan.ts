import type { ForensicEvent } from "./stateTypes.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import type { SearchPrefilterPlan } from "./searchFoldPrefilter.js";
import { abortError } from "./abortable.js";

// The super-timeline's paged worker scan, split out of superTimelineStore.ts (#3507).

export const MAX_QUERY_PAGE = 10_000;

/** One row as the worker sends it. */
export interface RawSuperScanRow {
  event: ForensicEvent;
  labels: string[];
  tagLabels?: string[]; // the row's event-tag labels, when the scan was asked for them (#2070)
  rowId: number;
  sortMs: number;
  at?: number; // in-page filter only: the row's index in its whole page
}

// Two phases, one per kind of row, so each page is a range read of the time index (#1429):
// dated rows by (timestamp_ms, row_id), then undated rows by row_id.
export interface SuperScanCursor {
  phase: "dated" | "undated";
  afterMs: number;
  afterRowId: number;
}

export interface SuperScanResult {
  rows: RawSuperScanRow[];
  nextCursor: SuperScanCursor | null;
  scanned?: number; // in-page filter only: every row the page read, candidates or not
}

/**
 * The worker fields for a text prefilter. Only a search sends one: whole-store readers
 * (eventBatches, scanWindow) must see every row. A plan that scans all (a lone-surrogate term)
 * sends none either.
 */
export function searchPrefilterQuery(search: SearchPrefilterPlan | null): Record<string, unknown> {
  return search
    ? {
        searchPrefilter: !search.scanAll,
        searchLike: search.like,
        searchFoldChars: search.foldChars,
        searchFoldNeedle: search.foldNeedle,
        searchEdgeObserved: search.edgeObserved,
      }
    : {};
}

/**
 * Every page of one scan, in the store's order, as the worker returns it. Once `signal` aborts
 * (#3551) no further page is requested and the scan throws an AbortError; a page already being
 * read finishes in the worker but is not handed on.
 */
export async function* superScanPages(
  dbPath: string,
  query: Record<string, unknown>,
  batchSize: number,
  signal?: AbortSignal,
): AsyncGenerator<SuperScanResult> {
  let cursor: SuperScanCursor | null = null;
  do {
    if (signal?.aborted) throw abortError();
    const result: SuperScanResult = await caseSqliteWorker.request<SuperScanResult>({
      op: "scanSuper",
      dbPath,
      query: {
        ...query,
        phase: cursor?.phase ?? "dated",
        afterMs: cursor?.afterMs,
        afterRowId: cursor?.afterRowId,
        limit: Math.max(1, Math.min(MAX_QUERY_PAGE, Math.floor(batchSize))),
      },
    });
    if (signal?.aborted) throw abortError();
    yield result;
    cursor = result.nextCursor;
  } while (cursor);
}

/** The rows' events, `batchSize` at a time. */
export async function* eventsInBatches(
  rows: AsyncIterable<{ event: ForensicEvent }>,
  batchSize: number,
): AsyncGenerator<ForensicEvent[]> {
  let batch: ForensicEvent[] = [];
  for await (const row of rows) {
    batch.push(row.event);
    if (batch.length >= batchSize) {
      yield batch;
      batch = [];
    }
  }
  if (batch.length) yield batch;
}

/**
 * The batches eventBatches would yield, minus the rows an in-page filter set aside (#3507).
 *
 * Each candidate carries its index in a page that read every row, and each page says how many it
 * read, so a candidate's rank in the WHOLE store is known and the batch edges fall exactly where
 * eventBatches puts them: batch k holds the candidates among rows k*batchSize .. (k+1)*batchSize-1.
 * A caller that sorts or caps within a batch then sees the same answer it saw over the full
 * batches, as long as it would have dropped every set-aside row anyway. A batch with no candidate
 * is skipped.
 */
export async function* candidateBatches(
  pages: AsyncIterable<SuperScanResult>,
  batchSize: number,
): AsyncGenerator<ForensicEvent[]> {
  let seen = 0;
  let current = 0;
  let batch: ForensicEvent[] = [];
  for await (const page of pages) {
    for (const row of page.rows) {
      const index = Math.floor((seen + (row.at ?? 0)) / batchSize);
      if (index !== current && batch.length) yield batch;
      if (index !== current) batch = [];
      current = index;
      batch.push(upgradeForensicEvent(row.event));
    }
    seen += page.scanned ?? page.rows.length;
  }
  if (batch.length) yield batch;
}
