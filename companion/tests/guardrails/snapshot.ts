// What a case holds after an import, in a form two cases can be compared by.

export type Event = Record<string, unknown> & { timestamp?: string };

/** Ids and file references that differ with every import and say nothing about its content. */
const CARRIED = new Set([
  "id",
  "sourceScreenshots",
  "importedAt",
  "importBatchId",
  "canonical",
  "sourceRecords",
]);
const EXAMPLE = ["description", "path", "srcIp", "dstIp"];

/** What an event says, without the ids and file references the import that carried it gave it. */
function said(e: Event): string {
  const rest = Object.fromEntries(Object.entries(e).filter(([key]) => !CARRIED.has(key)));
  // "record:N" is the record's place in the file, which moving records is meant to change.
  if (/^record:\d+$/.test(String(rest.sourceRecordId ?? ""))) rest.sourceRecordId = "record";
  // A grouped row shows one of its members as the example; which one may follow the file's order.
  if (Number(e.count ?? 1) > 1) for (const key of EXAMPLE) delete rest[key];
  return JSON.stringify(rest, Object.keys(rest).sort()).replace(/report [0-9a-f]{16}/, "report");
}
export const sayings = (events: readonly Event[]): string[] => events.map(said).sort();
