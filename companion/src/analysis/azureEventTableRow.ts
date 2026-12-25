// One row of the Azure Log Analytics `Event` table, as the Windows event it is (#4120).
//
// Log Analytics keeps the Security log in its own table (`SecurityEvent`, read by siemFieldPick.ts) and
// every other Windows log in `Event`: Sysmon, PowerShell, System, Defender. That table names the log in
// `EventLog`, the message in `RenderedDescription`, and puts the event's own XML in `EventData` inside a
// `<DataItem>` wrapper. No reader of a Windows event looks there, so each row was a generic Low line.
//
// The row is read ONCE, where a SIEM export's records enter the mapper, and every later reader (fields,
// clock, joins) sees the one decoded view. The view is made only when the event can really be read; any
// other row is returned as it came and stays the generic line it was. The record itself is not changed,
// and every column but the wrapped `EventData` and an empty `Message` is kept. Pure.

import { firstStr, getCI } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const TABLE = "Event";
// The keys the Windows mapper reads a log's name from. One that is filled in already says which log it is.
const LOG_NAME_KEYS = ["log_name", "channel", "winlog.channel", "source_name"];
const WRAPPED_EVENT =
  /^\s*<DataItem\b[^>]*>\s*(<(EventData|UserData)\b[^>]*(?:\/>|>[\s\S]*<\/\2>))\s*<\/DataItem>\s*$/;

/** The decoded view of an Azure `Event` row, or `rec` itself when it is not one or cannot be read. */
export function azureEventTableRow(rec: Row): Row {
  const log = firstStr(rec, ["EventLog"]);
  const table = firstStr(rec, ["Type"]);
  if (!log || (table && table !== TABLE) || firstStr(rec, LOG_NAME_KEYS)) return rec;
  if (!/^\d+$/.test(firstStr(rec, ["EventID"]))) return rec;
  const wrapped = getCI(rec, "EventData");
  const event = typeof wrapped === "string" ? WRAPPED_EVENT.exec(wrapped)?.[1] : undefined;
  if (!event) return rec;
  const message = firstStr(rec, ["Message"]) || firstStr(rec, ["RenderedDescription"]);
  return { ...rec, Channel: log, Message: message, EventData: event };
}
