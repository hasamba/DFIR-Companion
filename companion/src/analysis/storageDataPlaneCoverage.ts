// Cloud storage data-plane coverage for the exfiltration answer (#3709). On a scored case the
// StorageBlobLogs reads were in the case, yet synthesis wrote "blob reads are data-plane events that
// these logs do not hold" and scored exfiltration as not observed. The collection inventory now
// says, from what the case holds, whether storage data-plane rows exist, and the rules tell the
// model the three answers it may give: not collected, not checked, or what the rows show. Pure.

import type { ForensicEvent } from "./stateTypes.js";
import { CLOUD_SOURCE_LABELS } from "./cloudOnlyCase.js";

/** Importer source labels whose rows are storage data-plane requests (object reads and writes). */
export const STORAGE_DATA_PLANE_SOURCES: ReadonlySet<string> = new Set(["azure storage logs"]);

export interface StorageDataPlaneCoverage {
  /** Storage data-plane rows in the forensic timeline window. */
  rows: number;
  /** Storage data-plane rows elsewhere in the case: outside the window synthesis reads. */
  outside: number;
  /** The case holds cloud / tenant rows, so cloud storage is a place data could have left from. */
  cloud: boolean;
}

const labels = (e: ForensicEvent): string[] =>
  [...(e.sources ?? []), e.artifactName ?? ""].map((s) => s.trim().toLowerCase()).filter(Boolean);

const isStorageRow = (e: ForensicEvent): boolean => labels(e).some((n) => STORAGE_DATA_PLANE_SOURCES.has(n));

/** `events` is the window synthesis reads; `caseEvents`, when given, the whole forensic timeline. */
export function storageDataPlaneCoverage(
  events: readonly ForensicEvent[],
  caseEvents: readonly ForensicEvent[] = events,
): StorageDataPlaneCoverage {
  let rows = 0;
  let cloud = false;
  for (const e of events) {
    if (isStorageRow(e)) rows++;
    if (
      !cloud &&
      (e.canonical?.event.category === "cloud" || labels(e).some((n) => CLOUD_SOURCE_LABELS.has(n)))
    )
      cloud = true;
  }
  let all = 0;
  for (const e of caseEvents) if (isStorageRow(e)) all++;
  return { rows, outside: Math.max(0, all - rows), cloud };
}

/** The inventory line, or "" for a case with no cloud rows and no storage rows. */
export function renderStorageDataPlaneLine(c: StorageDataPlaneCoverage | undefined): string {
  if (!c || (!c.rows && !c.outside && !c.cloud)) return "";
  const outside = c.outside ? `${c.outside} row(s) outside the investigation window` : "";
  if (c.rows)
    return `- Cloud storage data-plane requests (Azure Storage Logs): ${c.rows} row(s) in the forensic timeline${outside ? `; ${outside}` : ""}`;
  if (outside)
    return `- Cloud storage data-plane requests (Azure Storage Logs): none in the investigation window; ${outside} — collected, not checked`;
  return "- Cloud storage data-plane requests (blob/object reads): none in the case — not collected";
}

export const STORAGE_EXFIL_RULE =
  '- Exfiltration from cloud storage: if the inventory says storage data-plane requests are not in the case, say they were "not collected". If it lists them but none of those rows are among the events you were given, say "not checked". Never say the logs do not hold data-plane reads while the inventory lists them; when you were given them, say what they show (caller, credential, blobs, bytes).';
