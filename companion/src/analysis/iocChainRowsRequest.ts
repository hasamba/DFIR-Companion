// #3528: the one-IOC chain slice request, read first like iocCandidatesRequest.ts (#2131): the read
// op answers needsIndex when the term index is missing or stale, and only then does the writer op
// build it and answer. The worker returns the rows the chain shows, never every candidate.
import { caseSqliteWorker } from "./caseSqliteWorker.js";

export interface RawIocChainRows<E> {
  /** The shown extraction rows, in chain order. */
  events: E[];
  /** Every matching row, shown or not. */
  total: number;
  earliest?: string;
  latest?: string;
  authoritative: boolean;
  /** The candidate rows the term index named, for the bench. */
  candidates: number;
}

type ReadReply<E> = RawIocChainRows<E> | { needsIndex: true };

export async function requestIocChainRows<E>(
  dbPath: string,
  key: string,
  ids: readonly string[],
  limit: number,
): Promise<RawIocChainRows<E>> {
  const message = { dbPath, key, ids: [...ids], limit };
  const read = await caseSqliteWorker.request<ReadReply<E>>({ ...message, op: "iocChainRowsRead" });
  if (!("needsIndex" in read)) return read;
  return caseSqliteWorker.request<RawIocChainRows<E>>({ ...message, op: "iocChainRows" });
}
