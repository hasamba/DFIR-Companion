import type { ForensicEvent } from "./stateTypes.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";

/**
 * The second look's lean read of a time window (#3345), behind SuperTimelineStore.windowPage.
 *
 * The same rows in the same order as paging query() over the window — dated rows by time then row,
 * then undated rows, which stay inside any window — but read on a keyset cursor and without what a
 * dashboard page needs and a sweep does not: no label join, no origin/host/label facets, and the
 * window's total counted once, on the first page, not on every page. The worker hands back the
 * stored JSON strings and they are parsed here; cloning parsed rows out of the worker cost more than
 * parsing them. Every row is upgraded exactly as query() upgrades it.
 *
 * Not scanWindow (#969): that is the remediation check's exception, and it needs both bounds where
 * the sweep's window can be open-ended.
 */

/** Where the next page starts: dated rows by (time, row), then undated rows by row. */
export interface SuperWindowCursor {
  phase: "dated" | "undated";
  afterMs: number;
  afterRowId: number;
}

export interface SuperWindowPageQuery {
  from?: string;
  to?: string;
  cursor?: SuperWindowCursor | null; // absent or null: the first page
  limit: number; // at most 10,000 rows; the worker clamps
}

export interface SuperWindowPage {
  events: ForensicEvent[];
  nextCursor: SuperWindowCursor | null; // null: the window is exhausted
  total?: number; // rows in the window, on the first page only
}

interface RawWindowPage {
  payloads: string[];
  nextCursor: SuperWindowCursor | null;
  total?: number;
}

export async function readSuperWindowPage(dbPath: string, q: SuperWindowPageQuery): Promise<SuperWindowPage> {
  const raw = await caseSqliteWorker.request<RawWindowPage>({
    op: "pageSuperWindow",
    dbPath,
    query: { from: q.from, to: q.to, cursor: q.cursor ?? null, limit: q.limit },
  });
  return {
    events: raw.payloads.map((payload) => upgradeForensicEvent(JSON.parse(payload) as ForensicEvent)),
    nextCursor: raw.nextCursor,
    ...(raw.total === undefined ? {} : { total: raw.total }),
  };
}
