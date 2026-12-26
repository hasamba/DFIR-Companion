import { accountKeyOf, actorLabel, autoRow, type AutoRow } from "./autoFindingRows.js";
import type { ForensicEvent } from "./stateTypes.js";

// Whose act a logged script is, for the two findings about script content (#4212): the commands a script
// holds and the C2 settings it defines. A false-positive mark covers one finding, so the same script run
// by an administrator and by an intruder must be two findings. Pure.

export interface ScriptRow {
  row: AutoRow;
  /** What the finding is about, without the account: host, day and script content. */
  act: string;
}

export const scriptRow = (event: ForensicEvent, index: number, act: string): ScriptRow => ({
  row: autoRow(event, index),
  act,
});

/**
 * One key per row, in order: rows with the same key are one finding. Tools that report one script block
 * do not all record the account, so a row without one joins the only account that has the same act. With
 * several accounts nothing says whose it is, and it stands alone.
 */
export function perAccountKeys(rows: readonly ScriptRow[]): string[] {
  const accountsOf = new Map<string, Set<string>>();
  for (const { row, act } of rows) {
    const account = accountKeyOf(row);
    if (account) accountsOf.set(act, (accountsOf.get(act) ?? new Set<string>()).add(account));
  }
  return rows.map(({ row, act }) => {
    const accounts = accountsOf.get(act);
    const only = accounts?.size === 1 ? [...accounts][0] : "";
    return `${act}\n${accountKeyOf(row) || only}`;
  });
}

const MAX_LABEL = 200;

/** ` by account X` for a finding's text; "" when no row names an account that may be written. */
export function byAccount(events: readonly ForensicEvent[]): string {
  for (const e of events) {
    const label = actorLabel(autoRow(e, 0));
    if (label && label.length <= MAX_LABEL) return ` by account ${label}`;
  }
  return "";
}
