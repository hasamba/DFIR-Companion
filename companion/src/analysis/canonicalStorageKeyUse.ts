// The envelope block of a "Storage account-key use" row (#4155): how many account-key operations one
// import saw on one storage account, by class and time. The storage key listing join reads it instead
// of the operation rows, which are capped, folded and (writes and deletes are Info) moved out of the
// forensic timeline before a later merge.
// And the block of a folded key-listing row (#4175): when each of its listings was.
// Kept beside canonicalEvent.ts so the envelope schema stays within its size bound.

import { z } from "zod";
import { agwAccessBlockSchema, agwWafBlockSchema } from "./canonicalAgwJoin.js";
import { webTransferJoinBlockSchema } from "./canonicalWebTransferJoin.js";

/** Time buckets kept per row. Past it the bucket width doubles, so the row stays near 20 KB. */
export const STORAGE_KEY_BUCKETS_MAX = 1_024;

/** The mapping version of a storage operation row whose import also wrote a use row; older rows did not. */
export const STORAGE_LOG_TALLIED_VERSION = "azure-storage-log-v2";

const count = z.number().int().nonnegative();

export const storageKeyUseBlockSchema = z.object({
  account: z.string().max(64), // lower-cased
  /** Bucket width in ms, a power of two; 1 = every operation at its own time. */
  width: z.number().int().positive(),
  /** [bucket index (time / width), reads, writes, deletes], in time order. */
  buckets: z.array(z.tuple([z.number().int(), count, count, count])).max(STORAGE_KEY_BUCKETS_MAX),
  /** Operations whose time is not readable: in no window. */
  undated: count,
  /** First and last dated record of the account in the import, of any credential (ms). */
  from: z.number().int().optional(),
  to: z.number().int().optional(),
});
export type StorageKeyUseBlock = z.infer<typeof storageKeyUseBlockSchema>;

/** Listing times kept per folded key-listing row. Past it, only the edges of growing time slots stay. */
export const STORAGE_KEY_LISTING_TIMES_MAX = 1_024;
const LISTING_SLOT_MS = 60_000;

export const storageKeyListingsBlockSchema = z.object({
  /** When each listing the row stands for was (ms), in time order. */
  times: z.array(z.number().int()).max(STORAGE_KEY_LISTING_TIMES_MAX),
});

/**
 * Listing times, each once, in time order and within the limit: past it, the first and the last time of
 * each time slot stay. The windows after them cover what the windows after all of them do while a slot is
 * shorter than a window, which holds for about a year of steady listings and a 24-hour window.
 */
export function boundedListingTimes(times: readonly number[]): number[] {
  const sorted = [...new Set(times)].sort((a, b) => a - b);
  let kept = sorted;
  for (let width = LISTING_SLOT_MS; kept.length > STORAGE_KEY_LISTING_TIMES_MAX; width *= 2) {
    const slot = (i: number): number => Math.floor(sorted[i] / width);
    kept = sorted.filter(
      (_, i) => i === 0 || i === sorted.length - 1 || slot(i) !== slot(i - 1) || slot(i) !== slot(i + 1),
    );
  }
  return kept;
}

/** The Azure data-plane blocks of the envelope, spread into it. */
export const azureDataPlaneEnvelopeBlocks = {
  agwAccess: agwAccessBlockSchema.optional(), // appGatewayAccess.ts, #3718: an access row's side of the WAF join across uploads
  agwWaf: agwWafBlockSchema.optional(), // appGatewayImport.ts, #3718: a WAF row's resolved verdicts, per transaction
  webTransferJoin: webTransferJoinBlockSchema.optional(), // webFileTransfers.ts, #4172: the request IDs of a file-transfer row
  storageKeyUse: storageKeyUseBlockSchema.optional(), // azureStorageKeyUse.ts, #4155: account-key operations by class and time
  storageKeyListings: storageKeyListingsBlockSchema.optional(), // azureStorageKeyListing.ts, #4175: the times of a folded key-listing row
};
