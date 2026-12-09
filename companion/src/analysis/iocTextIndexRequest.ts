// #3456: the one-time build of the text half of the ioc index (caseSqliteWorkerTextIoc.ts) for a case
// indexed before it existed, asked by the Hunt Workbench before its timed scan. Same handshake as
// iocCandidatesRequest.ts (#2131): the read op answers whether the index is current, and only when
// it is not is the writer asked to build it — a writer op on every hunt would move the case write
// sequence and defeat the caches keyed on it. A store read that still finds it stale builds it
// through caseSqliteWorker.requestBuildingIndex.
import { caseSqliteWorker } from "./caseSqliteWorker.js";

/** Build the text half of the ioc index if this case database does not have a current one. Idempotent. */
export async function prepareIocTextIndex(dbPath: string): Promise<void> {
  const state = await caseSqliteWorker.request<{ current: boolean }>({ op: "eventIocTextState", dbPath });
  if (!state.current) await caseSqliteWorker.request<boolean>({ op: "ensureEventIocText", dbPath });
}

/** #3470: the same one-time build for the Hunt host/source entries (caseSqliteWorkerHuntFields.ts). */
export async function prepareHuntFieldIndex(dbPath: string): Promise<void> {
  const state = await caseSqliteWorker.request<{ current: boolean }>({ op: "eventHuntFieldsState", dbPath });
  if (!state.current) await caseSqliteWorker.request<boolean>({ op: "ensureEventHuntFields", dbPath });
}

/** #3460: what one hunt reads once — see caseSqliteWorkerTextIoc.ts iocLinkedIds. */
export interface IocLinkLookup {
  /** Value -> ids of the events case IOCs with exactly that value (or alias) were extracted from. */
  ids: Record<string, readonly string[]>;
  /** Value -> ordinals of those events in the asked timeline, ascending. */
  ordinals: Record<string, readonly number[]>;
}

export function readIocLinks(
  dbPath: string,
  kind: "forensicTimeline" | "superTimeline",
  values: readonly string[],
): Promise<IocLinkLookup> {
  return caseSqliteWorker.request<IocLinkLookup>({ op: "iocLinkedIds", dbPath, kind, values: [...values] });
}

export interface IocLinkedPageQuery {
  linkedOrdinals: readonly number[];
  limit: number;
  huntHost?: string;
  huntSource?: string;
  severity?: string;
  entityId?: string;
  from?: string;
  to?: string;
}

/** One page of IOC-linked rows by ordinal, with the hunt's indexed filters applied. Read-only. */
export function readIocLinkedPage<T>(
  dbPath: string,
  kind: "forensicTimeline" | "superTimeline",
  query: IocLinkedPageQuery,
): Promise<{ entities: T[]; ordinals: number[]; nextCursor: number | null }> {
  return caseSqliteWorker.requestBuildingIndex({
    op: "iocLinkedPage",
    dbPath,
    kind,
    query: { ...query, linkedOrdinals: [...query.linkedOrdinals] },
  });
}
