import { parseCsvRecords } from "../../analysis/csvImport.js";

/**
 * Line-oriented halves of the rule-update re-scan delta (#3175): Hayabusa's CSV timeline and YARA's
 * stdout. Each output is cut into RECORDS (the raw text the importer reads) with a KEY per record —
 * what decides "the tool already reported this". Keys deliberately ignore what a rules update changes
 * without the match being new: a YARA rule's metadata/tag block, a CSV's column order.
 */

export interface KeyedRecord {
  key: string;
  raw: string;
}

/** Split text into logical CSV records: physical lines joined while a quoted field is still open. */
export function csvLogicalRecords(text: string): string[] {
  const out: string[] = [];
  let buf = "";
  let quotes = 0;
  let open = false;
  for (const line of text.split(/\r?\n/)) {
    buf = open ? `${buf}\n${line}` : line;
    open = true;
    for (const ch of line) if (ch === '"') quotes++;
    if (quotes % 2 === 0) {
      if (buf.trim()) out.push(buf);
      buf = "";
      quotes = 0;
      open = false;
    }
  }
  if (open && buf.trim()) out.push(buf);
  return out;
}

function csvFields(raw: string): string[] {
  for (const rec of parseCsvRecords(raw)) return rec;
  return [];
}

export interface CsvSide {
  header: string;
  columns: string[];
  rows: string[];
}

export function splitCsv(text: string): CsvSide | null {
  const recs = csvLogicalRecords(text);
  if (!recs.length) return null;
  const header = recs[0];
  return { header, columns: csvFields(header).map((c) => c.trim()), rows: recs.slice(1) };
}

/** Key each row by the values of `keyColumns` (named), so a reordered or extended header still matches. */
export function keyCsvRows(side: CsvSide, keyColumns: readonly string[]): KeyedRecord[] {
  const index = keyColumns.map((c) => side.columns.indexOf(c));
  return side.rows.map((raw) => {
    const f = csvFields(raw);
    return { raw, key: JSON.stringify(index.map((i) => (i >= 0 ? (f[i] ?? "") : ""))) };
  });
}

// A YARA `-s` string-match line belongs to the match header above it (same shape yaraImport reads).
const STRING_LINE = /^\s*0x[0-9a-fA-F]+:\$[A-Za-z0-9_*]*:/;
const HEADER_LINE = /^([A-Za-z_]\w*)\s+(.*)$/;

/** Rule name + scanned file, with the leading `[tags]` / `[meta]` blocks dropped. */
function yaraKey(header: string): string {
  const m = header.match(HEADER_LINE);
  if (!m) return header.trim();
  let rest = m[2].trim();
  while (rest.startsWith("[")) {
    const end = closingBracket(rest);
    if (end < 0) break;
    rest = rest.slice(end + 1).trim();
  }
  return `${m[1]}\u0000${rest}`;
}

// The `]` closing a block that starts at 0, skipping any inside a quoted meta value.
function closingBracket(s: string): number {
  let inQ = false;
  for (let i = 1; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"' && s[i - 1] !== "\\") inQ = !inQ;
    else if (ch === "]" && !inQ) return i;
  }
  return -1;
}

/** YARA stdout as records: each match header with the string lines that follow it. */
export function yaraRecords(text: string): KeyedRecord[] {
  const out: { header: string; lines: string[] }[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    if (STRING_LINE.test(line) && out.length) out[out.length - 1].lines.push(line);
    else out.push({ header: line, lines: [line] });
  }
  return out.map((r) => ({ key: yaraKey(r.header), raw: r.lines.join("\n") }));
}
