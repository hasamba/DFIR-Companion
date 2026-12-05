// The record-ledger group of a log importer's event (#3294). Kept apart from logRecordIdentity.ts so the
// timeline layer (correlation and the super-timeline key) can read it without importing from ingest.

// Every log importer's provenance group starts with this (`log-<idPrefix>:<24 hex>`, a shape the
// source-records route accepts), so its events can be told from cloud groups and from events of an
// import made before duplicate tracking (which carry no group).
export const LOG_GROUP_PREFIX = "log-";

/** The group when it is a log-ledger group, else undefined. */
export function logLedgerGroup(group: string | undefined): string | undefined {
  return group?.startsWith(LOG_GROUP_PREFIX) ? group : undefined;
}
