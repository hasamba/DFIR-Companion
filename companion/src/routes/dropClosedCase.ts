import { readdir } from "node:fs/promises";
import { join, relative } from "node:path";
import { shouldIgnoreDropFile } from "../analysis/dropScan.js";

// #3957: the drop sweep never imports into a closed or archived case (parity with the 423 from
// /import), so a dropped file just waits. GET /cases/:id/drop-status adds this note so the analyst
// sees why. Read-only: it counts, it never writes into the case or moves a file.

export interface ClosedCaseDropNote {
  caseStatus: "closed" | "archived";
  waitingCount: number;
  warning: string;
}

// Files the sweep would import: the same skip rule as its walk. A symlink is never imported, so it
// is not counted (the sweep reports links itself once the case is open).
async function countWaiting(dropDir: string): Promise<number> {
  let count = 0;
  const walk = async (dir: string): Promise<void> => {
    const entries = await readdir(dir, { withFileTypes: true }).catch(() => []);
    for (const e of entries) {
      const full = join(dir, e.name);
      if (shouldIgnoreDropFile(relative(dropDir, full))) continue;
      if (e.isDirectory()) await walk(full);
      else if (e.isFile()) count++;
    }
  };
  await walk(dropDir);
  return count;
}

/** The closed-case note for drop-status, or null when the case is open or nothing waits. */
export async function closedCaseDropNote(
  status: string | undefined,
  dropDir: string,
): Promise<ClosedCaseDropNote | null> {
  if (status !== "closed" && status !== "archived") return null;
  const waitingCount = await countWaiting(dropDir);
  if (waitingCount === 0) return null;
  const files = waitingCount === 1 ? "1 file waits" : `${waitingCount} files wait`;
  const action = status === "archived" ? "restore the case" : "reopen the case";
  return {
    caseStatus: status,
    waitingCount,
    warning: `Case is ${status} — ${files} in the drop folder; ${action} to import them`,
  };
}
