// Bring the stored forensic rows in line with the case's `attacker` labels (#4029): raise what a label
// now covers, give back what none covers any more, and take the old #4008 import stamp off once.
//
// Runs inside the caller's state-lock section, right before the forensic demote (composition/
// importDemote.ts), so on every path it comes after the tagger and the caps. Idempotent: a second run
// writes nothing. Reads the forensic timeline only, never the super-timeline.
//
// RESUMABLE. A lowered row that is now below the case minimum leaves for the super-timeline. It is captured
// there and deleted WITHOUT first being written back lowered: were it lowered in place and the capture then
// failed, it would carry no mark and no later sync could find it.

import { matchAttackerAddress, reconcileRaise } from "./attackerAddressRaise.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { hasOldAttackerStamp, withoutOldAttackerStamp } from "./entraAppCredentialSignIn.js";
import { rewriteStoredRows } from "./forensicRowRewrite.js";
import { SCAN_PAGE_ROWS, type ForensicRow, type ForensicRowStore } from "./forensicRows.js";
import { isGradePending, withoutGradePending } from "./gradeMark.js";
import type { ForensicEvent } from "./stateTypes.js";

export interface AttackerSyncResult {
  raised: number;
  lowered: number;
  /** Every row written or moved, a changed reason text included. */
  changed: number;
  /** Inbound connections of a labelled address the network refused: left at their own grade. */
  refusedInbound: number;
  /** Rows that should have left for the super-timeline but could not be copied there: still raised. */
  kept: number;
  /** Lowered rows below the case minimum, moved to the super-timeline. */
  demoted: ForensicEvent[];
}

export interface AttackerSyncDeps {
  store: ForensicRowStore & { databasePath?(caseId: string): string };
  addresses: ReadonlySet<string>;
  /** Rows the content tagger just finished on, though they still carry its mark (#2891). */
  graded?: ReadonlySet<string>;
  /** The case minimum: would the forensic demote move this row out? */
  leaves(e: ForensicEvent): boolean;
  /** Write rows to the super-timeline. False (or no store) keeps them, raised, for the next sync. */
  capture(rows: ForensicEvent[]): Promise<boolean>;
  /** The addresses with a malicious intel verdict; read only when an old #4008 stamp is found. */
  malicious(): Promise<ReadonlySet<string>>;
}

const NOTHING = (): AttackerSyncResult => ({
  raised: 0,
  lowered: 0,
  changed: 0,
  refusedInbound: 0,
  kept: 0,
  demoted: [],
});

/** The rows a sync must look at, a page at a time. With no label and no marked row, no row is read. */
export async function* candidatePages(
  deps: Pick<AttackerSyncDeps, "store" | "addresses">,
  caseId: string,
): AsyncGenerator<ForensicRow[]> {
  const { store, addresses } = deps;
  if (typeof store.databasePath !== "function") {
    // A store without the case database (tests): scan it.
    const ids: string[] = [];
    for await (const page of store.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
      for (const e of page)
        if (e.attackerRaise || hasOldAttackerStamp(e) || matchAttackerAddress(e, addresses)) ids.push(e.id);
    if (ids.length) yield store.forensicRowsById(caseId, ids);
    return;
  }
  const rowIds = await caseSqliteWorker.request<number[]>({
    op: "attackerCandidateRowIds",
    dbPath: store.databasePath(caseId),
    addresses: [...addresses],
  });
  for (let i = 0; i < rowIds.length; i += SCAN_PAGE_ROWS)
    yield store.forensicRowsByRowId(caseId, rowIds.slice(i, i + SCAN_PAGE_ROWS));
}

/** The row as the labels want it: the one decision the sync writes and the count before a label reads. */
export function wantedRow(
  e: ForensicEvent,
  deps: Pick<AttackerSyncDeps, "addresses" | "graded">,
  malicious: ReadonlySet<string>,
): ForensicEvent {
  const clean = withoutOldAttackerStamp(e, malicious);
  const waits = isGradePending(e) && !deps.graded?.has(e.id) && !e.attackerRaise;
  return waits ? clean : reconcileRaise(clean, deps.addresses);
}

/** Run the sync. Call it inside the case's state lock. */
export async function syncAttackerRows(deps: AttackerSyncDeps, caseId: string): Promise<AttackerSyncResult> {
  const out = NOTHING();
  let malicious: ReadonlySet<string> | undefined;
  for await (const page of candidatePages(deps, caseId)) {
    if (page.some((r) => hasOldAttackerStamp(r.event))) malicious ??= await deps.malicious();
    await settlePage(deps, caseId, page, (e) => wantedRow(e, deps, malicious ?? new Set()), out);
  }
  return out;
}

async function settlePage(
  deps: AttackerSyncDeps,
  caseId: string,
  page: readonly ForensicRow[],
  want: (e: ForensicEvent) => ForensicEvent,
  out: AttackerSyncResult,
): Promise<void> {
  const leaving: { rowId: number; event: ForensicEvent }[] = [];
  const staying: ForensicRow[] = [];
  const before = new Map(page.map((r) => [r.rowId, r.event]));
  for (const row of page) {
    const next = want(row.event);
    if (matchAttackerAddress(row.event, deps.addresses) === "refused") out.refusedInbound++;
    if (next === row.event) continue;
    const moves =
      !next.attackerRaise && deps.leaves(next) && (!isGradePending(next) || deps.graded?.has(next.id));
    if (moves) leaving.push({ rowId: row.rowId, event: next });
    else staying.push(row);
  }
  for (const w of await rewriteStoredRows(deps.store, caseId, staying, want)) {
    const was = before.get(w.rowId);
    out.changed++;
    if (w.event.attackerRaise && !was?.attackerRaise) out.raised++;
    else if (!w.event.attackerRaise && w.event.severity !== was?.severity) out.lowered++;
  }
  if (!leaving.length) return;
  const rows = leaving.map((l) => l.event);
  if (!(await deps.capture(rows.map(withoutGradePending)))) {
    out.kept += rows.length;
    return;
  }
  await deps.store.deleteForensicRows(
    caseId,
    leaving.map((l) => l.rowId),
  );
  out.lowered += rows.length;
  out.changed += rows.length;
  out.demoted.push(...rows);
}
