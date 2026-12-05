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

// Hayabusa and Chainsaw read Windows records, and a Hayabusa row and a Chainsaw row of ONE record merge
// into one row (#688). Their groups name the parser (`log-hayabusa.<idPrefix>:<24 hex>`), so correlation
// keeps two groups of the SAME parser apart (#3361) while a Hayabusa group and a Chainsaw group may meet.
export type RecordParser = "hayabusa" | "chainsaw";
const RECORD_PARSERS: readonly RecordParser[] = ["hayabusa", "chainsaw"];
const recordParserMark = (parser: RecordParser): string => `${LOG_GROUP_PREFIX}${parser}.`;

/** The group prefix of one Hayabusa or Chainsaw import. */
export const recordParserGroupPrefix = (parser: RecordParser, idPrefix: string): string =>
  `${recordParserMark(parser)}${idPrefix}`;

/** The correlation facts of an event's group: the parser's own fact for Hayabusa and Chainsaw groups. */
export function logGroupFacts(group: string | undefined): {
  logGroup?: string;
  hayabusaGroup?: string;
  chainsawGroup?: string;
} {
  const log = logLedgerGroup(group);
  if (!log) return {};
  const parser = RECORD_PARSERS.find((p) => log.startsWith(recordParserMark(p)));
  return parser ? { [`${parser}Group`]: log } : { logGroup: log };
}
