// #3560: a forensic page read answers each row's stored JSON text, parsed here on the main thread.
//
// The SQLite worker used to JSON.parse every row of a page (up to 10,000 events for GET /state) and
// the pool then structured-cloned the whole object graph to the main thread: a parse in the worker,
// a serialise out and a deserialise in. The main thread built every object either way, so parsing
// the text here costs it no more than copying the clone in did, and the worker-side parse and the
// clone go away. The objects are the same: the stored text is the JSON.stringify of a plain event.
//
// Only StateStore.queryForensicTimeline asks for the text (`rawPayloads`). The Hunt ioc= merge, the
// linked-row reads and the super-timeline still answer parsed objects (caseSqliteWorker.ts).

/** A forensic page as the worker answers it: `payloads` when the read asked for rawPayloads. */
export interface WorkerForensicPage<T> {
  entities?: T[];
  payloads?: string[];
  /** Row ordinals parallel to the rows, so a post-filtered page can resume from the right row. */
  ordinals?: number[];
  nextCursor: number | null;
  total: number;
}

export interface ParsedForensicPage<T> {
  entities: T[];
  ordinals?: number[];
  nextCursor: number | null;
  total: number;
}

/**
 * The page with its rows as objects, keys in the order the object reply had them. The whole page is
 * parsed before the caller upgrades any row, the order the worker's own parse kept.
 */
export function parseForensicPage<T>(page: WorkerForensicPage<T>): ParsedForensicPage<T> {
  const { payloads, entities, ...rest } = page;
  const rows = payloads ? payloads.map((payload) => JSON.parse(payload) as T) : (entities ?? []);
  return { entities: rows, ...rest };
}
