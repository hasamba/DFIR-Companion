// The named-location label at write time (#4054), for the paths that write super-timeline rows no
// settle will stamp first: the batched Velociraptor driver and the streamed cloud import. The row's
// address lives in its canonical envelope, which the store would otherwise derive on append.
// The label is not part of a row's identity (superBaseContentKey, caseSqliteWorkerSuper.ts), so a
// row written with it and one written without it are the same row to the store's dedup.
//
// Write only: nothing here reads the super-timeline (ARCHITECTURE.md → "The forensic /
// super-timeline boundary").

import { upgradeForensicEvent } from "./canonicalEvent.js";
import { namedAddressCarrier } from "./namedLocationCarry.js";
import type { NamedLocationLedger } from "./namedLocations.js";
import type { ForensicEvent } from "./stateTypes.js";

/** The rows as the ledger says they should read; the same objects where no location applies. */
export function labelRowsForWrite(events: ForensicEvent[], ledger: NamedLocationLedger): ForensicEvent[] {
  if (!ledger.namedLocations?.length) return events;
  const label = namedAddressCarrier(ledger);
  return events.map((e) => {
    const upgraded = upgradeForensicEvent(e);
    const next = label(upgraded);
    return next === upgraded ? e : next;
  });
}
