// #3558: which case-database reads may use the reserved quick-read lane (caseSqliteWorkerPool.ts).
//
// The pool's two general readers serve every read. A whole-case load or a super-timeline search can
// hold both for seconds, and a short read such as the analyst tag list then queued behind them. A
// third reader, reserved for the reads below, removes that wait. Heavy reads never use it, so the
// number of heavy reads that run at once is unchanged.
//
// A read qualifies only when its cost is bounded by the request itself, not by the size of the case
// (one meta row, a capped page), and an analyst waits on it directly. Anything not named here — a new
// op, an unknown scope, an oversized page — fails closed onto the general readers. The quick lane is
// one FIFO thread, so a misclassified read would make every quick read wait behind it.

// One storage_meta row: the lineage map alone (eventAliasRead.ts), read by every tag and comment list.
const QUICK_OPS = new Set(["loadEventAliases"]);

// Measured and deliberately left on the general readers: the status checks a heavy read asks first
// (stateExists, superMigrateNeeded, superMeta, eventIocTextState, eventHuntFieldsState). They are
// cheap, but fast-tracking them only lets the heavy read behind them start sooner and compete: on a
// synthetic large case the case-open panels and a concurrent super-timeline search got slower.

/** The largest tagger page, and the deepest offset into it, a quick read may ask for (the route's page cap). */
export const QUICK_READ_ITEM_CAP = 5000;

function isCappedCount(value: unknown): boolean {
  return Number.isInteger(value) && (value as number) >= 0 && (value as number) <= QUICK_READ_ITEM_CAP;
}

// tagsQuery: the analyst list (its size follows what analysts did, not the case) or one shallow tagger
// page. Not the tagger tags of named rows (a background sync names thousands; ~200 ms measured) nor
// the author-prefix read, which returns one rule's every tag.
function isQuickTagsQuery(query: unknown): boolean {
  if (typeof query !== "object" || query === null) return false;
  const q = query as { scope?: unknown; limit?: unknown; offset?: unknown };
  if (q.scope === "analyst") return true;
  if (q.scope === "tagger") return isCappedCount(q.limit) && isCappedCount(q.offset);
  return false;
}

/** True when `message` is a read the reserved quick lane may serve. */
export function isQuickRead(message: Record<string, unknown>): boolean {
  const op = message.op;
  if (typeof op !== "string") return false;
  if (QUICK_OPS.has(op)) return true;
  if (op === "tagsQuery") return isQuickTagsQuery(message.query);
  return false;
}
