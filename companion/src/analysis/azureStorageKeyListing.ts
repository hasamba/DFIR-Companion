// When each listing of a storage key was, kept on the row that counts them (#4175).
//
// Repeated listings by one caller on one storage account fold into one row at the first one's time, on
// purpose (#2476): a service lists keys all day. The key-use join (azureStorageKeyToRead.ts) needs every
// time, because each listing opens its own window, so the folded row carries them. Pure.
//
// Azure writes a begin and an end record for one call, and only the end record says that it failed. The
// begin record of a refused listing (#4224; azureUploadHistory.ts finds it) is stored as a failure too.

import { boundedListingTimes } from "./canonicalStorageKeyUse.js";
import type { MappedEvent, SiemEvent } from "./siemImport.js";

/** The operation that lists the keys of a storage account. */
export function isListKeys(action: string): boolean {
  return /storageaccounts\/listkeys\/action/i.test((action ?? "").trim());
}

/** The begin record of a refused listing: its status in the row key, and what its text ends with. */
export const REFUSED_LISTING_STATUS = "refused-start";
export const REFUSED_LISTING_NOTE = "this call failed";

/** From the rows to aggregate: adds the listing times to a finished row that folded several of them. */
export function keyListingTimes(mapped: readonly MappedEvent[]): (event: SiemEvent) => SiemEvent {
  const byKey = new Map<string, number[]>();
  for (const row of mapped) {
    const event = row.canonical?.event;
    if (event?.type !== "storage-key-list" || event.outcome !== "success") continue;
    const time = Date.parse(row.timestamp);
    if (!Number.isFinite(time)) continue;
    const times = byKey.get(row.aggKey);
    if (times) times.push(time);
    else byKey.set(row.aggKey, [time]);
  }
  return (event) => {
    const times = (event.count ?? 1) > 1 ? byKey.get(event.aggKey ?? "") : undefined;
    if (!times || !event.canonical) return event;
    return {
      ...event,
      canonical: { ...event.canonical, storageKeyListings: { times: boundedListingTimes(times) } },
    };
  };
}
