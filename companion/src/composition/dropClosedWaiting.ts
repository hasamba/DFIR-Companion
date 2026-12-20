/**
 * Files waiting in a closed or archived case's drop folder (#3968).
 *
 * The sweep never imports into a closed case (parity with the 423 from /import); drop-status shows
 * the waiting files instead (#3957). The sweep tells open dashboards — the same drop-status push the
 * other drop changes use — only when the waiting set differs from the last one it saw, so an idle
 * poll stays quiet. An open case's sweep forgets the set, so files that wait after the next close are
 * announced again.
 */
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import { logLine } from "../logging/serverLogger.js";
import { listWaitingDropFiles } from "../routes/dropClosedCase.js";

export interface DropClosedWaiting {
  /**
   * True for a closed or archived case — the sweep stops there — after one push if its waiting files
   * changed since the last sweep. False for an open case, whose last waiting set is forgotten.
   */
  holds(caseId: string, status: string | undefined, dropDir: string): Promise<boolean>;
}

export function createDropClosedWaiting(
  casesRoot: () => string,
  onDropStatus: ((caseId: string) => void) | undefined,
): DropClosedWaiting {
  const last = new CaseKeyedMap<string>(casesRoot);
  const check = async (caseId: string, dropDir: string): Promise<void> => {
    try {
      const stamp = JSON.stringify([...(await listWaitingDropFiles(dropDir))].sort());
      if (stamp === (last.get(caseId) ?? "[]")) return;
      last.set(caseId, stamp);
      onDropStatus?.(caseId);
    } catch (err) {
      logLine(`[drop] ${caseId}: could not list files waiting in the closed case: ${(err as Error).message}`);
    }
  };
  return {
    async holds(caseId, status, dropDir) {
      if (status !== "closed" && status !== "archived") {
        last.delete(caseId);
        return false;
      }
      await check(caseId, dropDir);
      return true;
    },
  };
}
