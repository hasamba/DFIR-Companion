// The CSV with the analyst's chosen timeline columns (#4389). Every cell goes through row(), so a
// value from evidence cannot become a spreadsheet formula.
import { byEventTime } from "../analysis/forensicSort.js";
import type { ForensicEvent, InvestigationState } from "../analysis/stateTypes.js";
import { readColumn } from "../analysis/timelineColumns.js";
import { row } from "./csv.js";

export const columnCsvHeader = (ids: readonly string[]): string => `${row([...ids])}\n`;

export const columnCsvLine = (event: ForensicEvent, ids: readonly string[]): string =>
  `${row(ids.map((id) => readColumn(event, id)))}\n`;

/** The forensic timeline export's rows (scope and false positives applied), with these columns. */
export function forensicColumnCsv(state: InvestigationState, ids: readonly string[]): string {
  const lines = [...state.forensicTimeline].sort(byEventTime).map((e) => columnCsvLine(e, ids));
  return columnCsvHeader(ids) + lines.join("");
}
