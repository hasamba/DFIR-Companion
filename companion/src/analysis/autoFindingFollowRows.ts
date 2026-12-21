import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { followCoveringFindings } from "./autoFindingFollow.js";
import type { InvestigationState } from "./stateTypes.js";
import type { StateStore } from "./stateStore.js";

/**
 * #3832: the follow pass for a save that holds only the overview (Watson's finding review).
 *
 * The pass finds an auto finding's rows through the forensic rows' `relatedFindingIds`, and the
 * overview carries no rows. Loading the whole forensic timeline is what the overview avoids, so this
 * reads only every forensic row's id and links (one worker query) and hands the pass id-only stubs.
 * Unlinked rows are included so a citation of a live row is never mistaken for a dead one.
 * The stubs are never saved: the caller saves the returned findings through `saveOverview`, which
 * leaves the stored forensic rows exactly as they are. Reads the forensic timeline only.
 */
export async function followWithStoredLinks(
  store: Pick<StateStore, "databasePath">,
  state: InvestigationState,
): Promise<InvestigationState> {
  const pairs = await caseSqliteWorker.request<[string, string[]][]>({
    op: "forensicFindingLinks",
    dbPath: store.databasePath(state.caseId),
  });
  const stubs = pairs.map(([id, links]) => ({ id, relatedFindingIds: links }));
  const followed = followCoveringFindings({
    ...state,
    forensicTimeline: stubs as unknown as InvestigationState["forensicTimeline"],
  });
  return { ...followed, forensicTimeline: state.forensicTimeline };
}
