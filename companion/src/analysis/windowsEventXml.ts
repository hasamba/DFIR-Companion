// The `<EventData>` / `<UserData>` part of a Windows event in XML, read into a flat row. Shared by the
// XML event log importer and by exports that carry the same XML as text inside a JSON or CSV record
// (the Azure Log Analytics `SecurityEvent` table). Pure.

type Row = Record<string, unknown>;

// Decode the five predefined XML entities + numeric character references. Event data (command
// lines, registry paths, messages) routinely carries escaped `&amp; &lt; &gt; &quot; &#xNN;`.
export function decodeXmlEntities(s: string): string {
  return s.replace(/&(#x?[0-9a-fA-F]+|amp|lt|gt|quot|apos);/g, (m, ent: string) => {
    switch (ent) {
      case "amp":
        return "&";
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "quot":
        return '"';
      case "apos":
        return "'";
      default: {
        const code =
          ent[1] === "x" || ent[1] === "X" ? parseInt(ent.slice(2), 16) : parseInt(ent.slice(1), 10);
        return Number.isFinite(code) && code > 0 ? String.fromCodePoint(code) : m;
      }
    }
  });
}

// The self-closed form is tried first: read as an opening tag, `<Data Name="A" />` ran on to the next
// `</Data>` and took the field after it.
const DATA_RE = /<Data\b([^>]*?)(?:\/>|>([\s\S]*?)<\/Data>)/gi;
const NAME_ATTR_RE = /\bName="([^"]*)"/i;
// Generic leaf element (used to flatten <UserData> children and <RenderingInfo>).
const LEAF_RE = /<([A-Za-z0-9_:.\-]+)\b[^>]*>([^<]*)<\/\1>/g;

// Parse the `<EventData>` / `<UserData>` payload into a flat { Name → value } object. Modern
// exports use `<Data Name="X">v</Data>`; some events render positional `<Data>v</Data>` (captured
// as Data1, Data2…) or a `<UserData>` block of arbitrary leaf elements (captured by tag name).
export function parseEventData(eventBlock: string): Row {
  const out: Row = {};

  const edMatch = /<EventData\b[^>]*>([\s\S]*?)<\/EventData>/i.exec(eventBlock);
  if (edMatch) {
    let positional = 0;
    DATA_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = DATA_RE.exec(edMatch[1])) !== null) {
      const openAttrs = m[1] ?? "";
      const raw = m[2] ?? "";
      const nameM = NAME_ATTR_RE.exec(openAttrs);
      const value = decodeXmlEntities(raw).trim();
      if (nameM) out[decodeXmlEntities(nameM[1]).trim()] = value;
      else out[`Data${++positional}`] = value;
    }
  }

  const udMatch = /<UserData\b[^>]*>([\s\S]*?)<\/UserData>/i.exec(eventBlock);
  if (udMatch) {
    LEAF_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = LEAF_RE.exec(udMatch[1])) !== null) {
      const tag = m[1];
      if (/^(UserData|EventXML|RuleAndFileData)$/i.test(tag)) continue; // skip wrapper containers
      const value = decodeXmlEntities(m[2]).trim();
      if (value && out[tag] === undefined) out[tag] = value;
    }
  }

  return out;
}

// One record's text is read several times while it is mapped (its fields, its time, its clock check).
const parsedByRecord = new WeakMap<object, { text: string; data: Row | undefined }>();

/** The fields of `text` when it is a record's `<EventData>` XML; undefined for any other text. */
export function eventDataFromXml(rec: object, text: string): Row | undefined {
  const known = parsedByRecord.get(rec);
  if (known?.text === text) return known.data;
  const fields = /^\s*<(?:EventData|UserData)\b/i.test(text) ? parseEventData(text) : {};
  const data = Object.keys(fields).length ? fields : undefined;
  parsedByRecord.set(rec, { text, data });
  return data;
}
