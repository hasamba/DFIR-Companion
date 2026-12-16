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
  /** The case holds cloud / tenant rows, so cloud storage is a place data could have left from. */
  cloud: boolean;
}

const labels = (e: ForensicEvent): string[] =>
  [...(e.sources ?? []), e.artifactName ?? ""].map((s) => s.trim().toLowerCase()).filter(Boolean);

export function storageDataPlaneCoverage(events: readonly ForensicEvent[]): StorageDataPlaneCoverage {
  let rows = 0;
  let cloud = false;
  for (const e of events) {
    const names = labels(e);
    if (names.some((n) => STORAGE_DATA_PLANE_SOURCES.has(n))) rows++;
    if (!cloud && (e.canonical?.event.category === "cloud" || names.some((n) => CLOUD_SOURCE_LABELS.has(n))))
      cloud = true;
  }
  return { rows, cloud };
}

/** The inventory line, or "" for a case with no cloud rows and no storage rows. */
export function renderStorageDataPlaneLine(c: StorageDataPlaneCoverage | undefined): string {
  if (!c || (!c.rows && !c.cloud)) return "";
  if (c.rows)
    return `- Cloud storage data-plane requests (Azure Storage Logs): ${c.rows} row(s) in the forensic timeline`;
  return "- Cloud storage data-plane requests (blob/object reads): none in the case — not collected";
}

export const STORAGE_EXFIL_RULE =
  '- Exfiltration from cloud storage: if the inventory says storage data-plane requests are not in the case, say they were "not collected". If it lists them but none of those rows are among the events you were given, say "not checked". Never say the logs do not hold data-plane reads while the inventory lists them; when you were given them, say what they show (caller, credential, blobs, bytes).';
