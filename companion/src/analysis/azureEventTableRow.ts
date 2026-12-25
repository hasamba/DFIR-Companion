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
const LOG_NAME_KEYS = ["log_name", "channel", "Channel", "winlog.channel", "source_name"];

const WRAPPER = /^\s*<DataItem\b[^<>]*>\s*(?=<(EventData|UserData)\b)/;
const WRAPPER_END = "</DataItem>";
const ROOT = /^<(EventData|UserData)\b[^<>]*>/;
const FIELD = /\s*<(Data|Binary)\b[^<>]*(?:\/>|>[^<]*<\/\1>)/y;
const TAG = /[^<]*<\/?[A-Za-z][^<>]*>/y;

/** Does `part`, matched again and again from the start, cover the whole text (but trailing space)? */
function coveredBy(part: RegExp, text: string): boolean {
  let at = 0;
  for (;;) {
    part.lastIndex = at;
    if (!part.test(text)) return !text.slice(at).trim();
    at = part.lastIndex;
  }
}

/**
 * The event's own XML out of its wrapper, or undefined when it is not exactly what Windows writes. The
 * reader of that XML (windowsEventXml.ts) looks for tags by pattern, so a comment, CDATA or an unclosed
 * tag in an edited file could pass for a field, or be slow to read. Windows writes none of them: it
 * escapes every `<` in a value.
 */
function unwrapEvent(text: string): string | undefined {
  const wrapper = WRAPPER.exec(text);
  const end = text.trimEnd();
  if (!wrapper || !end.endsWith(WRAPPER_END)) return undefined;
  const event = end.slice(wrapper[0].length, -WRAPPER_END.length).trimEnd();
  const root = ROOT.exec(event);
  if (!root) return undefined;
  if (root[0].endsWith("/>")) return root[0] === event ? event : undefined;
  const close = `</${root[1]}>`;
  if (!event.endsWith(close)) return undefined;
  const body = event.slice(root[0].length, -close.length);
  const readable =
    root[1] === "EventData"
      ? coveredBy(FIELD, body)
      : coveredBy(TAG, body) && !/<\/?(?:Event|User)Data\b/i.test(body);
  return readable ? event : undefined;
}

/** The decoded view of an Azure `Event` row, or `rec` itself when it is not one or cannot be read. */
export function azureEventTableRow(rec: Row): Row {
  const log = firstStr(rec, ["EventLog"]);
  const table = firstStr(rec, ["Type"]);
  if (!log || (table && table !== TABLE) || firstStr(rec, LOG_NAME_KEYS)) return rec;
  if (!/^\d+$/.test(firstStr(rec, ["EventID"]))) return rec;
  const wrapped = getCI(rec, "EventData");
  const event = typeof wrapped === "string" ? unwrapEvent(wrapped) : undefined;
  if (!event) return rec;
  const message = firstStr(rec, ["Message"]) || firstStr(rec, ["RenderedDescription"]);
  return { ...rec, Channel: log, Message: message, EventData: event };
}
