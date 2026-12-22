import { upgradeForensicEvent } from "./canonicalEvent.js";
import type { SiemEvent } from "./siemImport.js";
import type { ForensicEvent } from "./stateTypes.js";

/**
 * A parsed row with its `labelAddresses` on its envelope (#4029), for an importer whose rows carry none.
 * The envelope is the one the loader would derive from the row anyway, so no other reader sees a change.
 */
export function stampLabelAddresses(row: SiemEvent): SiemEvent {
  const { labelAddresses, ...rest } = row;
  if (!labelAddresses?.length) return rest;
  const { canonical } = upgradeForensicEvent(rest as unknown as ForensicEvent);
  return canonical ? { ...rest, canonical: { ...canonical, labelAddresses } } : rest;
}
