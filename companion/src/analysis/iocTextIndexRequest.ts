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

/** #3460: value -> ids of the events case IOCs with exactly that value were extracted from. Read-only. */
export function readIocLinkedIds(
  dbPath: string,
  values: readonly string[],
): Promise<Record<string, readonly string[]>> {
  return caseSqliteWorker.request<Record<string, readonly string[]>>({
    op: "iocLinkedIds",
    dbPath,
    values: [...values],
  });
}
