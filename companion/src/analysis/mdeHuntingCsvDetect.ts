// Detection of a Defender advanced-hunting CSV export (#3714): the portal's Export button writes the
// result table as CSV. The JSON row predicate runs on the first data rows, so CSV and JSON share one
// definition — but an event-table row also needs an AH id column (ReportId or DeviceId), because a
// generic EDR CSV with Timestamp, ActionType and DeviceName would otherwise satisfy it.

import { looksLikeMdeHunting } from "./mdeHuntingImport.js";
import { ahTableOf } from "./mdeHuntingTables.js";

const SAMPLE_ROWS = 5;
const AH_ID_COLUMNS = ["reportid", "deviceid"];

export function mdeHuntingCsvSig(headers: readonly string[], rows: readonly string[][]): boolean {
  const names = headers.map((h) => h.trim());
  const hasId = names.some((h) => AH_ID_COLUMNS.includes(h.toLowerCase()));
  return rows.slice(0, SAMPLE_ROWS).some((cols) => {
    const row = Object.fromEntries(names.map((h, i) => [h, (cols[i] ?? "").trim()]));
    if (ahTableOf(row) !== null) return true;
    return hasId && looksLikeMdeHunting(row);
  });
}
