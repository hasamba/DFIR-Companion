// Handle context for a deletion (#3920). A Security 4656 (handle requested) and 4660 (object deleted)
// are graded Info by the event table, so a real import sent them to the super-timeline only, and the
// Sensitive Access panel — which reads the forensic timeline — never showed the handle context or a
// deletion candidate. Grading every 4656 up would flood the record (a file server logs one per open),
// so only the rows tied to a DELETE access are raised to Low: the 4656 / 4660 that share host, pid,
// logon session and handle with a 4663 whose AccessMask holds DELETE (0x10000), from the same import.
//
// Which ones, per DELETE access on a handle:
//   - the LATEST 4656 at or before the access — an earlier open of the same handle value belongs to an
//     earlier lifecycle (Windows hands the value back out once the handle is closed);
//   - each 4660 at or after the access, inside the delete window, and not past the next 4656 or 4658
//     on that handle — the next open or close ends this lifecycle, so a reused handle cannot mis-pair.
// Comparisons are inclusive: exports often truncate all three records to the same second.
//
// Pure: the settle step (routes/importSettleDeletion.ts) reads the rows and writes the raise. It reads
// the forensic timeline only, never the super-timeline (CLAUDE.md §7).
import type { ForensicEvent } from "./stateTypes.js";
import { handleKey, hostKey, ms } from "./accessIndexes.js";
import { DELETE_WINDOW_MS } from "./sensitiveAccess.js";

const DELETE_RIGHT = 0x10000;

/** A lifecycle row on a handle: a 4656 open, a 4658 close or a 4660 delete. */
export interface HandleLifecycleRow {
  id: string;
  at: number;
  kind: "open" | "close" | "delete";
  /** Still Info — the only rows this may raise. */
  info: boolean;
}

/** host + pid + logon session + handle; null when any part is missing. */
function joinKey(e: ForensicEvent): string | null {
  const hk = handleKey(e.canonical);
  return hk && e.asset ? `${hostKey(e.asset)}|${hk}` : null;
}

function holdsDelete(mask: string | undefined): boolean {
  if (!mask || !/^0x[0-9a-f]{1,8}$/i.test(mask)) return false;
  return (parseInt(mask, 16) & DELETE_RIGHT) !== 0;
}

/** The join key and time of a graded 4663 that exercised DELETE; null for any other row. */
export function deleteAccessOf(e: ForensicEvent): { key: string; at: number } | null {
  const ev = e.canonical?.event;
  if (ev?.category !== "file" || ev.type !== "access" || e.severity === "Info") return null;
  if (!holdsDelete(e.canonical?.file?.access?.mask)) return null;
  const key = joinKey(e);
  const at = ms(e.timestamp);
  return key && at !== null ? { key, at } : null;
}

const LIFECYCLE: Record<string, HandleLifecycleRow["kind"]> = {
  "handle-request": "open",
  "handle-closed": "close",
  "object-deleted": "delete",
};

/** A 4656 / 4658 / 4660 row as a lifecycle entry with its join key; null for any other row. */
export function lifecycleOf(e: ForensicEvent): { key: string; row: HandleLifecycleRow } | null {
  const ev = e.canonical?.event;
  const kind = ev?.category === "file" ? LIFECYCLE[ev.type] : undefined;
  if (!kind || e.gradePending === "held") return null;
  const key = joinKey(e);
  const at = ms(e.timestamp);
  if (!key || at === null) return null;
  return { key, row: { id: e.id, at, kind, info: e.severity === "Info" } };
}

/** The ids of the Info 4656 / 4660 rows a DELETE access on the same handle ties to its deletion. */
export function pairedHandleRows(
  accesses: ReadonlyMap<string, readonly number[]>,
  lifecycles: ReadonlyMap<string, readonly HandleLifecycleRow[]>,
): Set<string> {
  const out = new Set<string>();
  for (const [key, times] of accesses) {
    const rows = [...(lifecycles.get(key) ?? [])].sort((a, b) => a.at - b.at);
    for (const at of times) for (const id of pairedWith(rows, at)) out.add(id);
  }
  return out;
}

function pairedWith(rows: readonly HandleLifecycleRow[], at: number): string[] {
  const ids: string[] = [];
  const open = rows.filter((r) => r.kind === "open" && r.at <= at).pop();
  if (open?.info) ids.push(open.id);
  // The next open or close strictly after the access ends the lifecycle; a 4660 at that same instant
  // still pairs (same-second exports), anything later belongs to the next use of the handle value.
  const end = rows.find((r) => r.kind !== "delete" && r.at > at);
  const to = Math.min(at + DELETE_WINDOW_MS, end ? end.at : Infinity);
  for (const r of rows) if (r.kind === "delete" && r.info && r.at >= at && r.at <= to) ids.push(r.id);
  return ids;
}

/** `e` raised from Info to Low; any other grade is kept (this never lowers one). */
export function raiseHandleRow(e: ForensicEvent): ForensicEvent {
  return e.severity === "Info" ? { ...e, severity: "Low" } : e;
}
