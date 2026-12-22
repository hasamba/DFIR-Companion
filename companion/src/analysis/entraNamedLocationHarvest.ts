// What an upload's Entra audit records teach the named-location ledger (#4011). Read from the
// records, not graded rows, so a severity floor or a repeated record loses nothing.

import { readEntraAuditRecord } from "./entraAuditRecord.js";
import { namedLocationRecordOf } from "./entraNamedLocation.js";
import type { NamedLocationRecord } from "./namedLocations.js";

export function namedLocationRecords(records: readonly Record<string, unknown>[]): NamedLocationRecord[] {
  return records.flatMap((rec) => {
    const audit = readEntraAuditRecord(rec);
    const record = audit ? namedLocationRecordOf(audit, rec) : null;
    return record ? [record] : [];
  });
}
