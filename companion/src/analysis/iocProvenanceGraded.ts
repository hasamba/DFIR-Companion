// #3503: the provenance badge's read. classifyIocProvenance asks one thing per IOC — is it named by
// any row graded Low or higher? — so only those rows can change its answer. Reading them straight
// from the case database replaces a term-index lookup over every IOC value plus a fetch of every
// candidate row, which on a large case was nearly the whole super-timeline (minutes, gigabytes).
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { SEVERITY_RANK } from "./forensicGate.js";
import type { ForensicEvent, Severity } from "./stateTypes.js";

/** The grades that make an IOC detection-linked: the ones classifyIocProvenance counts. */
export const DETECTION_SEVERITIES: readonly Severity[] = (Object.keys(SEVERITY_RANK) as Severity[]).filter(
  (s) => SEVERITY_RANK[s] >= SEVERITY_RANK.Low,
);

/** Every forensic and super row graded Low or higher, in row order. Call after the case is migrated. */
export async function requestIocGradedRows(dbPath: string): Promise<ForensicEvent[]> {
  const rows = await caseSqliteWorker.request<ForensicEvent[]>({
    op: "iocProvenanceGradedRows",
    dbPath,
    severities: [...DETECTION_SEVERITIES],
  });
  return rows.map(upgradeForensicEvent);
}
