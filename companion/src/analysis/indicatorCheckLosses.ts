// What the indicator check could not search (#4385), and the one place its "Not found" sentence is
// written: it must not read as "clean" when rows were removed, cut at import, not yet imported, or
// when the check did not finish.

import { readOverCapCounts } from "./overCapClause.js";

export interface CheckLosses {
  /** Rows the super-timeline cap removed over the case's life; the times are the last removal's. */
  evictedRows: number;
  evictedFrom: string;
  evictedTo: string;
  cutGroups: number;
  cutRowsKept: number;
  filesNotImported: number;
  /** The import status could not be read, so files may be waiting or failed. */
  filesUnknown: boolean;
}

export const NO_LOSSES: CheckLosses = {
  evictedRows: 0,
  evictedFrom: "",
  evictedTo: "",
  cutGroups: 0,
  cutRowsKept: 0,
  filesNotImported: 0,
  filesUnknown: false,
};

/** The row-limit cuts the case's import notes state. Not every importer writes one. */
export function cutsFromNotes(notes: ReadonlyArray<{ description?: string }>): {
  cutGroups: number;
  cutRowsKept: number;
} {
  let cutGroups = 0;
  let cutRowsKept = 0;
  for (const note of notes) {
    const counts = readOverCapCounts(note.description ?? "");
    cutGroups += counts.groups;
    cutRowsKept += counts.keptRows;
  }
  return { cutGroups, cutRowsKept };
}

export function lossClauses(losses: CheckLosses): string[] {
  const out: string[] = [];
  if (losses.evictedRows > 0) {
    const span =
      losses.evictedFrom && losses.evictedTo
        ? ` (the last removal held events from ${losses.evictedFrom} to ${losses.evictedTo})`
        : "";
    out.push(`${losses.evictedRows} row(s) were removed by the super-timeline limit${span}`);
  }
  if (losses.cutGroups > 0) {
    const kept =
      losses.cutRowsKept > 0
        ? ` (${losses.cutRowsKept} row(s) of them are recorded as kept in the super-timeline)`
        : "";
    out.push(`imports cut ${losses.cutGroups} group(s) at the import row limit${kept}`);
  }
  if (losses.filesNotImported > 0)
    out.push(`${losses.filesNotImported} file(s) are waiting or failed to import`);
  if (losses.filesUnknown)
    out.push("the import status file could not be read, so waiting or failed files are unknown");
  return out;
}

export type CheckStatus = "running" | "done" | "cancelled" | "failed" | "interrupted";

export interface Coverage {
  status: CheckStatus;
  rowsForensic: number;
  rowsSuperOnly: number;
  /** The case's rows changed while the check read them. */
  changedDuringRun: boolean;
  losses: CheckLosses;
}

const STOPPED: Partial<Record<CheckStatus, string>> = {
  cancelled: "the check was stopped",
  failed: "the check failed",
  interrupted: "the server stopped during the check",
  running: "the check is still running",
};

/** True only when every row the case holds was read, so "Not found" may be said at all. */
export const fullyChecked = (c: Coverage): boolean => c.status === "done" && !c.changedDuringRun;

/** What one value with no matching row says. `stale`: the case changed after the check. */
export function notFoundText(coverage: Coverage, stale: boolean): string {
  const total = coverage.rowsForensic + coverage.rowsSuperOnly;
  if (!fullyChecked(coverage)) {
    const why = STOPPED[coverage.status] ?? "the case changed during the check";
    return `Not fully checked: ${why}. No match in the ${total} row(s) read so far.`;
  }
  const searched = `Not found in ${total} rows (forensic ${coverage.rowsForensic}, super-timeline only ${coverage.rowsSuperOnly}).`;
  const losses = lossClauses(coverage.losses);
  const notClean = losses.length ? ` This is not a clean result: ${losses.join("; ")}.` : "";
  const changed = stale ? " The case changed since this check. Check again." : "";
  return `${searched}${notClean}${changed}`;
}
