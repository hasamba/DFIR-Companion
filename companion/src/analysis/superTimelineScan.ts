import type { ForensicEvent } from "./stateTypes.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import type { SearchPrefilterPlan } from "./searchFoldPrefilter.js";

// The super-timeline's paged worker scan, split out of superTimelineStore.ts (#3507).

export const MAX_QUERY_PAGE = 10_000;

/** One row as the worker sends it. `event` is null only for a row an in-page filter set aside. */
export interface RawSuperScanRow {
  event: ForensicEvent | null;
  labels: string[];
  tagLabels?: string[]; // the row's event-tag labels, when the scan was asked for them (#2070)
  rowId: number;
  sortMs: number;
}

// Two phases, one per kind of row, so each page is a range read of the time index (#1429):
// dated rows by (timestamp_ms, row_id), then undated rows by row_id.
interface SuperScanCursor {
  phase: "dated" | "undated";
  afterMs: number;
  afterRowId: number;
}

interface SuperScanResult {
  rows: RawSuperScanRow[];
  nextCursor: SuperScanCursor | null;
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

/** Every page of one scan, in the store's order, as the worker returns it. */
export async function* superScanPages(
  dbPath: string,
  query: Record<string, unknown>,
  batchSize: number,
): AsyncGenerator<RawSuperScanRow[]> {
  let cursor: SuperScanCursor | null = null;
  do {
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
    yield result.rows;
    cursor = result.nextCursor;
  } while (cursor);
}

/**
 * The batches eventBatches would yield, minus the rows an in-page filter set aside (#3507).
 *
 * Every row of the store still arrives, a set-aside one as a null event, so the batch edges are
 * counted on the WHOLE store exactly as eventBatches counts them: batch k holds the candidates
 * among rows k*batchSize .. (k+1)*batchSize-1. A caller that sorts or caps within a batch then
 * sees the same answer it saw over the full batches, as long as it would have dropped every
 * set-aside row anyway. A batch with no candidate is skipped.
 */
export async function* candidateBatches(
  pages: AsyncIterable<RawSuperScanRow[]>,
  batchSize: number,
): AsyncGenerator<ForensicEvent[]> {
  let seen = 0;
  let batch: ForensicEvent[] = [];
  for await (const rows of pages) {
    for (const row of rows) {
      if (row.event) batch.push(upgradeForensicEvent(row.event));
      seen += 1;
      if (seen % batchSize === 0) {
        if (batch.length) yield batch;
        batch = [];
      }
    }
  }
  if (batch.length) yield batch;
}
