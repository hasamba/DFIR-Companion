import type { ForensicEvent } from "./stateTypes.js";
import { abortError } from "./abortable.js";
import {
  LoginGraphBuilder,
  loginEdgeEvents,
  type LoginEdgeEvent,
  type LoginEdgeEventsQuery,
} from "./loginGraph.js";

// The login graph's reads of the super-timeline (#3507). An analyst-facing surface: no AI reads
// either result, and nothing here writes or promotes a row.
//
// The graph is one aggregate over every row, so it is reused through the store's scan memo until
// the rows change (superTimelineMemo.ts) — opening the graph again, or with another edge cap, does
// not re-read the case. The drill-down for one edge reads only the rows whose stored JSON can name
// the edge's host, in the exact batches a full read would see, so its answer is the full read's.

/** The memo name. Bump the suffix when the kept builder's shape changes. */
export const LOGIN_GRAPH_SCAN = "login-graph-v1";

/** Nodes plus edges above which a built graph is returned but not kept. */
export const MAX_CACHED_LOGIN_GRAPH_ENTRIES = 50_000;

/** What these loaders read from the super-timeline store — nothing else. */
export interface LoginGraphSource {
  eventBatches(caseId: string): AsyncIterable<ForensicEvent[]>;
  memoizeScan?<T>(
    caseId: string,
    name: string,
    reduce: (batches: AsyncIterable<ForensicEvent[]>) => Promise<T>,
    opts?: { cacheable?: (value: T) => boolean },
  ): Promise<T>;
  eventBatchesWithText?(caseId: string, term: string): AsyncIterable<ForensicEvent[]>;
}

/**
 * Every logon row, aggregated. The builder may be shared with later callers: read it with
 * `build()`, never `add()` to it. A gone client (`signal`) stops this caller's scan at the next
 * batch; an unfinished scan is never kept.
 */
export async function loadLoginGraph(
  source: LoginGraphSource,
  caseId: string,
  signal?: AbortSignal,
): Promise<LoginGraphBuilder> {
  const reduce = async (batches: AsyncIterable<ForensicEvent[]>): Promise<LoginGraphBuilder> => {
    const graph = new LoginGraphBuilder();
    for await (const batch of batches) {
      if (signal?.aborted) throw abortError(); // #2121: stop streaming for a gone client
      graph.add(batch);
    }
    return graph;
  };
  if (!source.memoizeScan) return reduce(source.eventBatches(caseId));
  return source.memoizeScan(caseId, LOGIN_GRAPH_SCAN, reduce, {
    cacheable: (graph) => graph.size <= MAX_CACHED_LOGIN_GRAPH_ENTRIES,
  });
}

/**
 * The events behind one edge. Per batch: match, sort, and fill up to `limit`, counting every
 * match — the same steps over the same batches as a full read. The host prefilter only leaves out
 * rows the exact match would reject: parseLoginEvent's host is stored text (the canonical target
 * or the asset — for a row with no envelope too, whose read-time envelope takes the asset).
 */
export async function loadLoginEdgeEvents(
  source: LoginGraphSource,
  caseId: string,
  query: LoginEdgeEventsQuery,
): Promise<{ events: LoginEdgeEvent[]; total: number }> {
  const batches = source.eventBatchesWithText
    ? source.eventBatchesWithText(caseId, query.host)
    : source.eventBatches(caseId);
  let total = 0;
  const events: LoginEdgeEvent[] = [];
  for await (const batch of batches) {
    const partial = loginEdgeEvents(batch, query);
    total += partial.total;
    if (events.length < query.limit) events.push(...partial.events.slice(0, query.limit - events.length));
  }
  return { events, total };
}
