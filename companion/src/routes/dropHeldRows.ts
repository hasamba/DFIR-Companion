import { dropReviewStoreFor, holdRule, sameVersion, type FileVersion } from "../analysis/dropReviewStore.js";
import type { DropStatus } from "../analysis/dropStatus.js";

/**
 * The raw-file banner does not offer a file the drop review holds (#4358). The rows are hidden as the
 * status is READ and stay stored: no later sweep has to find the file again when it is let in.
 *
 * Hidden: in the open review, set to Later, or replaced since the analyst let it in. A replaced file that
 * was let in without a review stays listed (the next sweep decides), and so does any replaced file while
 * the review is off, because then nothing would take the new version.
 */
export async function withoutHeldRows(
  cases: { stateDir: (caseId: string) => string },
  caseId: string,
  status: DropStatus,
  onDisk: (relpath: string) => Promise<Omit<FileVersion, "relpath"> | null>,
): Promise<DropStatus> {
  const rows = status.pendingRawInputs;
  if (!rows.length) return status;
  // Unreadable record: show what is stored. Run tools says why it does nothing.
  const state = await dropReviewStoreFor(cases)
    .load(caseId)
    .catch(() => null);
  if (!state) return status;
  const rule = holdRule(state);
  const held = async (relpath: string): Promise<boolean> => {
    const d = rule(relpath);
    if (d === "held") return true;
    if (!d || d.auto) return false; // `auto`: Run refuses it now, the next sweep takes the new version
    const now = await onDisk(relpath);
    return !!now && !sameVersion(d, now);
  };
  const hide = await Promise.all(rows.map((p) => held(p.relpath)));
  const shown = rows.filter((_, i) => !hide[i]);
  const hidden = rows.length - shown.length;
  // Every listed file is held but more wait unlisted: an empty list would take the banner away from them.
  if (!hidden || (!shown.length && status.pendingCount > rows.length)) return status;
  return { ...status, pendingRawInputs: shown, pendingCount: status.pendingCount - hidden };
}
