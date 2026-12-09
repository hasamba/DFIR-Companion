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
