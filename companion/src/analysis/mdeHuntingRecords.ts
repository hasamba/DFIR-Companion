// Defender advanced-hunting records from a JSON / NDJSON export or the portal's CSV Export (#3714).
// JSON keeps the reader it always had; anything else is read as a CSV table, each row adapted so the
// mappers and the sign-in ledger see what the JSON export of the same row gives them.

import { readCloudRecords } from "./cloudRecords.js";
import { stripBom } from "./tolerantJson.js";
import { extractRecords, normalizeTime } from "./siemImport.js";
import { readField } from "./mdeHuntingFields.js";

type Row = Record<string, unknown>;

export interface MdeHuntingRecords {
  records: Row[];
  format: string;
}

const WHOLE_NUMBER = /^-?\d+$/;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/;

/**
 * One CSV row in its JSON shape. A whitespace-only cell is empty (as a JSON export has no value
 * there), and ErrorCode, a number in JSON, becomes one again: the sign-in ledger hashes it, so a
 * string would make a CSV re-export of an imported sign-in a conflict instead of a duplicate.
 */
function ahCsvRow(row: Row): Row {
  return Object.fromEntries(
    Object.entries(row).map(([k, v]) => {
      const s = typeof v === "string" ? v.trim() : v;
      if (s === "") return [k, ""];
      if (k.toLowerCase() === "errorcode" && typeof s === "string" && WHOLE_NUMBER.test(s))
        return [k, Number(s)];
      return [k, v];
    }),
  );
}

/** The export's records: JSON as before, else CSV rows in their JSON shape. */
export function readMdeHuntingRecords(text: string): MdeHuntingRecords {
  const t = stripBom(text).body.trimStart();
  if (!t.trim()) return { records: [], format: "empty" };
  if (t[0] === "{" || t[0] === "[") return extractRecords(text);
  const { records, format } = readCloudRecords(text, ahCsvRow);
  return { records, format };
}

/**
 * A note for CSV rows whose time the importer cannot read as UTC (a portal export written with
 * display-formatted times). Their events keep the time as written; nothing guesses a zone or order.
 */
export function mdeHuntingCsvTimeNote(read: MdeHuntingRecords): string {
  if (read.format !== "csv") return "";
  const unread = read.records.filter((r) => {
    const raw = readField(r, "Timestamp") ?? readField(r, "TimeGenerated");
    return raw != null && !ISO_TIME.test(normalizeTime(String(raw)));
  }).length;
  if (unread === 0) return "";
  return `${unread} CSV row(s) have a time not in ISO UTC form and keep it as written — export with UTC times`;
}
