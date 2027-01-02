// What a served or sent document is made of, read by its own grammar, for sinkStructure.test.ts.
// A document's SHAPE (rows and columns, elements, headings, tables) must not depend on the text the
// evidence holds. Each reader here throws when the document is not well formed at all.
import { parse as parseScript } from "acorn";
import JSZip from "jszip";
import { marked, type Token } from "marked";

/** RFC 4180, strictly: a quote only opens a field, and inside one only `""` or the closing quote. */
export function csvRecords(text: string): string[][] {
  const records: string[][] = [];
  let record: string[] = [];
  const field = /(?:"((?:[^"]|"")*)"|([^",\r\n]*))(,|\r\n|\n|$)/y;
  const body = text.replace(/^\uFEFF/, "").replace(/\r?\n$/, "");
  for (;;) {
    const at = field.lastIndex;
    const m = field.exec(body);
    if (!m) throw new Error(`not CSV at ${JSON.stringify(body.slice(at, at + 80))}`);
    record.push(m[1] === undefined ? m[2] : m[1].replaceAll('""', '"'));
    if (m[3] === ",") continue;
    records.push(record);
    record = [];
    if (m[3] === "") return records;
  }
}

/** HTML start and end tags with their attribute names, in order, and each script's body. */
export function htmlShape(text: string): { tags: string[]; scripts: { type: string; body: string }[] } {
  const tags: string[] = [];
  const scripts: { type: string; body: string }[] = [];
  const next = /<!--[\s\S]*?(?:-->|$)|<![^>]*>|<\/?([a-zA-Z][^\s/>]*)/g;
  const attribute = /[\s/]*(?:([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?)?/y;
  for (let m = next.exec(text); m; m = next.exec(text)) {
    if (!m[1]) continue;
    const name = m[1].toLowerCase();
    const closing = m[0].startsWith("</");
    const attributes: Record<string, string> = {};
    let end = next.lastIndex;
    for (;;) {
      attribute.lastIndex = end;
      const a = attribute.exec(text)!;
      end = attribute.lastIndex;
      if (!a[1]) break;
      attributes[a[1].toLowerCase()] = a[2] ?? a[3] ?? a[4] ?? "";
    }
    while (/\s/.test(text[end] ?? "")) end++;
    if (text[end] !== ">") throw new Error(`a broken tag: ${JSON.stringify(text.slice(m.index, end + 40))}`);
    next.lastIndex = end + 1;
    tags.push(`${closing ? "/" : ""}${name} ${Object.keys(attributes).join(" ")}`.trim());
    const url = attributes.href ?? attributes.src ?? attributes.action ?? "";
    if (/^\s*(javascript|vbscript|data:text\/html)/i.test(url)) throw new Error(`a script URL: ${url}`);
    if (closing || !/^(script|style|textarea|title)$/.test(name)) continue;
    const close = new RegExp(`</${name}(?=[\\s/>])`, "gi");
    close.lastIndex = next.lastIndex;
    const found = close.exec(text);
    if (!found) throw new Error(`<${name}> is never closed`);
    if (name === "script")
      scripts.push({ type: attributes.type ?? "", body: text.slice(next.lastIndex, found.index) });
    next.lastIndex = found.index;
  }
  return { tags, scripts };
}

function checkScript(type: string, body: string): void {
  if (/json/i.test(type)) JSON.parse(body);
  else if (body.trim())
    parseScript(body, { ecmaVersion: "latest", sourceType: type === "module" ? "module" : "script" });
}

/** XML 1.0, strictly: balanced elements, quoted attributes, known entities, legal characters. */
export function xmlShape(text: string): string[] {
  const illegal = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]|\p{Surrogate}/u.exec(text);
  if (illegal) throw new Error(`a character XML forbids: U+${illegal[0].charCodeAt(0).toString(16)}`);
  const badEntity = /&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)/.exec(text);
  const elements: string[] = [];
  const open: string[] = [];
  const token =
    /<\?[\s\S]*?\?>|<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<!DOCTYPE[^>]*>|<\/([\w:.-]+)\s*>|<([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"<]*"|'[^'<]*'))*)\s*(\/?)>|[^<]+|</g;
  for (const m of text.matchAll(token)) {
    if (m[0] === "<") throw new Error(`a stray "<": ${JSON.stringify(text.slice(m.index, m.index + 60))}`);
    if (m[1]) {
      if (open.pop() !== m[1]) throw new Error(`</${m[1]}> closes nothing`);
    } else if (m[2]) {
      elements.push(m[2]);
      if (!m[4]) open.push(m[2]);
    }
  }
  if (open.length) throw new Error(`<${open.at(-1)}> is never closed`);
  if (badEntity)
    throw new Error(`a bare "&": ${JSON.stringify(text.slice(badEntity.index, badEntity.index + 40))}`);
  return elements;
}

/** A Word document's headings, tables and links. Its runs and plain paragraphs follow the prose. */
export function docxShape(xml: string): string[] {
  xmlShape(xml);
  const part = /<(w:tbl|w:tr|w:tc|w:hyperlink|w:instrText)[\s>/]|<w:pStyle w:val="(Heading\d|Title)"/g;
  return [...xml.matchAll(part)].map((m) => m[1] ?? m[2]);
}

const STRUCTURE = new Set([
  "heading",
  "table",
  "code",
  "html",
  "link",
  "image",
  "list",
  "hr",
  "blockquote",
  "def",
]);

/** The blocks and links the product's own Markdown parser sees; text, emphasis and spans do not count. */
export function markdownShape(text: string): string[] {
  const shape: string[] = [];
  const walk = (tokens: readonly Token[]): void => {
    for (const token of tokens) {
      const t = token as Token & {
        depth?: number;
        href?: string;
        tokens?: Token[];
        items?: Token[];
        header?: { tokens: Token[] }[];
        rows?: { tokens: Token[] }[][];
      };
      if (/^\s*(javascript|vbscript|data:text\/html):/i.test(t.href ?? ""))
        throw new Error(`a script link: ${t.href}`);
      if (STRUCTURE.has(t.type))
        shape.push(
          t.type === "heading"
            ? `heading ${t.depth}`
            : t.type === "table"
              ? `table ${t.header!.length}x${t.rows!.length}`
              : t.type,
        );
      for (const cell of [...(t.header ?? []), ...(t.rows ?? []).flat()]) walk(cell.tokens);
      walk(t.tokens ?? []);
      walk(t.items ?? []);
    }
  };
  walk(marked.lexer(text));
  return shape;
}

/** Keys and value kinds of a JSON document; arrays keep their length. */
export function jsonShape(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(jsonShape).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.entries(value)
      .map(([k, v]) => `${k.replace(/zqx[\s\S]*/, "zqx")}:${jsonShape(v)}`)
      .sort()
      .join(",")}}`;
  return value === null ? "null" : typeof value;
}

export interface Shape {
  /** What it was read as. */
  readonly kind: string;
  /** Compared with the benign document's; each entry is one row, element or block. */
  readonly parts: readonly string[];
}

const FORMULA = /^[\s\u200B\uFEFF]*[=+\-@]|^[\t\r]/;

function csvShape(text: string): Shape {
  const records = csvRecords(text);
  // A leading "#" line is a file's own comment head, not a record.
  const table = records.filter((r, i) => !(i < 20 && r[0]?.startsWith("#")));
  const width = table[0]?.length ?? 0;
  const odd = table.find((r) => r.length !== width && !(r.length === 1 && r[0] === ""));
  if (odd)
    throw new Error(`a CSV record of ${odd.length} fields under ${width}: ${odd.join("|").slice(0, 120)}`);
  const formula = records.flat().find((c) => c.includes("zqx") && FORMULA.test(c));
  if (formula) throw new Error(`a CSV formula: ${JSON.stringify(formula.slice(0, 80))}`);
  return { kind: "csv", parts: table.map((r) => `row of ${r.length}`) };
}

function htmlParts(text: string): Shape {
  const { tags, scripts } = htmlShape(text);
  for (const s of scripts) checkScript(s.type, s.body);
  // Paragraphs, list items, emphasis and code spans follow the prose itself (a multi-line description
  // has more of them, by design). Everything else is the document's own structure.
  return { kind: "html", parts: tags.filter((t) => !/^\/?(p|ul|ol|li|br|em|strong|code|del)\b/.test(t)) };
}

/**
 * The shape of one document, by its media type or, inside a zip, its file name. Null for a type no
 * reader here knows.
 */
export function shapeOf(type: string, text: string): Shape | null {
  if (/csv/.test(type)) return csvShape(text);
  if (/html/.test(type)) return htmlParts(text);
  if (/markdown|\.md$/.test(type)) return { kind: "markdown", parts: markdownShape(text) };
  if (/ndjson|jsonl/.test(type))
    return {
      kind: "ndjson",
      parts: text
        .split("\n")
        .filter(Boolean)
        .map((l) => jsonShape(JSON.parse(l))),
    };
  if (/json/.test(type)) return { kind: "json", parts: [jsonShape(JSON.parse(text))] };
  if (/^word\/document\/xml$/.test(type)) return { kind: "docx", parts: docxShape(text) };
  if (/svg|xml|\.rels$/.test(type)) return { kind: "xml", parts: xmlShape(text) };
  if (/javascript/.test(type)) return (checkScript("", text), { kind: "script", parts: [] });
  if (/text\/plain|yaml|\.txt$|\.log$/.test(type))
    return { kind: "lines", parts: text.split("\n").map(() => "line") };
  return null;
}

/** A zip's members as [name, shape]; a member name that leaves the folder it is unpacked into fails. */
export async function zipShapes(bytes: Buffer): Promise<[string, Shape | null, string][]> {
  const zip = await JSZip.loadAsync(bytes);
  const out: [string, Shape | null, string][] = [];
  for (const entry of Object.values(zip.files)) {
    const name = (entry as { unsafeOriginalName?: string }).unsafeOriginalName ?? entry.name;
    if (/^[/\\]|(^|\/)\.\.(\/|$)|\\|[\u0000-\u001f\u007f]|^[A-Za-z]:/.test(name))
      throw new Error(`an unsafe zip entry name: ${JSON.stringify(name)}`);
    if (entry.dir) continue;
    const text = await entry.async("string");
    out.push([name, shapeOf(name.toLowerCase().replace(/\.(csv|html|svg|xml|json)$/, "/$1"), text), text]);
  }
  return out;
}

/** RFC 6266 as this server writes it: a quoted ASCII name, and optionally filename* in UTF-8. */
export const CONTENT_DISPOSITION =
  /^(attachment|inline)(; filename="[^"\\\u0000-\u001f\u007f-\uffff]*")?(; filename\*=UTF-8''[A-Za-z0-9!#$&+.^_`|~%-]*)?$/;
