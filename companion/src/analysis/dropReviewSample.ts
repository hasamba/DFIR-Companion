/**
 * Turn the first bytes of a dropped file into complete records (#4334). The importers' own detection expects
 * the whole text, and a large JSON list that is cut in the middle reads as unknown there, so the cut is made
 * at the end of a record here. Pure: the bytes are read by composition/dropReviewRead.ts.
 */
import { splitCsvLine } from "./firewallVpn.js";
import { getPath, isObject } from "./siemFieldPick.js";

export type SampleRow = Record<string, unknown>;

export interface DropSample {
  /** Complete JSON records or CSV rows; empty for plain text. */
  records: SampleRow[];
  /** Complete text lines; empty when the text gave records. */
  lines: string[];
  /** The text up to the end of the last complete record: safe for the importers' detection. */
  text: string;
}

const MAX_RECORDS = 200;
const MAX_LINES = 400;
/** Keys that hold a list of records in a wrapped export (importDetect.ts reads the same ones). */
const CONTAINERS = new Set(
  ["Records", "data", "events", "records", "results", "logs", "value", "alerts", "entries", "hits"].map((k) =>
    k.toLowerCase(),
  ),
);

const parseObject = (text: string): SampleRow | null => {
  try {
    const v: unknown = JSON.parse(text);
    return isObject(v) ? v : null;
  } catch {
    return null;
  }
};

/** The record inside an Elastic hit, with the hit's index kept. */
const unwrapHit = (r: SampleRow): SampleRow => (isObject(r._source) ? { _index: r._index, ...r._source } : r);

/** The records a wrapped page holds, or the object itself. */
function pageRecords(o: SampleRow): SampleRow[] {
  const hits = getPath(o, "hits.hits");
  if (Array.isArray(hits)) return hits.filter(isObject);
  for (const [k, v] of Object.entries(o))
    if (CONTAINERS.has(k.toLowerCase()) && Array.isArray(v) && v.some(isObject)) return v.filter(isObject);
  return [o];
}

interface Frame {
  open: "{" | "[";
  start: number;
  /** An array whose objects are records, or the root. */
  holdsRecords: boolean;
}

/** Whether an array opening here holds records: at the root, or under a container key near it. */
function arrayHoldsRecords(stack: readonly Frame[], key: string): boolean {
  return stack.length === 0 || (stack.length <= 2 && CONTAINERS.has(key.toLowerCase()));
}

/**
 * Every complete record of JSON text that may stop anywhere: a list, a wrapped list, or values one after the
 * other. Strings are skipped as strings, so a brace in a message never ends a record.
 */
function scanJson(text: string): { records: SampleRow[]; end: number } {
  const stack: Frame[] = [];
  const found: { row: SampleRow; root: boolean }[] = [];
  let key = "";
  let end = 0;
  for (let i = 0; i < text.length && found.length < MAX_RECORDS; i++) {
    const c = text[i];
    if (c === '"') {
      const from = i + 1;
      for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === "\\") i++;
      key = text.slice(from, Math.min(i, from + 64));
    } else if (c === "{" || c === "[") {
      const holdsRecords = c === "[" && arrayHoldsRecords(stack, key);
      stack.push({ open: c, start: i, holdsRecords });
    } else if (c === "}" || c === "]") {
      const frame = stack.pop();
      if (!frame) break; // not JSON
      const parent = stack.at(-1);
      if (c === "}" && (!parent || parent.holdsRecords)) {
        const row = parseObject(text.slice(frame.start, i + 1));
        if (row) {
          found.push({ row, root: !parent });
          end = i + 1;
        }
      }
    }
  }
  const inner = found.filter((f) => !f.root).map((f) => f.row);
  const records = inner.length ? inner : found.flatMap((f) => pageRecords(f.row));
  return { records: records.slice(0, MAX_RECORDS).map(unwrapHit), end };
}

/** One JSON object per line; null when the text is not JSON Lines. */
function jsonLines(lines: readonly string[]): SampleRow[] | null {
  const rows: SampleRow[] = [];
  for (const line of lines.slice(0, MAX_RECORDS)) {
    const t = line.trim().replace(/,$/, "");
    if (!t) continue;
    if (t[0] !== "{") return null;
    const row = parseObject(t);
    if (!row) return null;
    // Only the first lines decide the shape: `{` alone on a line is pretty-printed JSON.
    rows.push(...pageRecords(row));
  }
  return rows.length ? rows.map(unwrapHit) : null;
}

const delimiterOf = (header: string): string =>
  ["\t", ";", ","].find((d) => header.split(d).length >= 3) ?? "";

const cells = (line: string, delimiter: string): string[] =>
  (delimiter === "," ? splitCsvLine(line) : line.split(delimiter)).map((c) =>
    c.trim().replace(/^"([\s\S]*)"$/, "$1"),
  );

/** Rows of a table whose first line names the columns; null for anything else. */
export function tableRows(header: string, lines: readonly string[]): SampleRow[] | null {
  const delimiter = delimiterOf(header);
  if (!delimiter || header.startsWith("#")) return null;
  const names = cells(header, delimiter);
  if (names.some((n) => !n || n.length > 80 || !/^[A-Za-z_@$][\w .@$:/()[\]-]*$/.test(n))) return null;
  const rows = lines
    .slice(0, MAX_RECORDS)
    .map((l) => cells(l, delimiter))
    .filter((v) => v.length === names.length) // a quoted line break splits a row: that row is left out
    .map((v) => Object.fromEntries(names.map((n, i) => [n, v[i]])));
  return rows.length ? rows : null;
}

/** The complete lines of a window. `cut`: the text may stop inside its last line. */
const completeLines = (text: string, cut: boolean): string[] => {
  const all = text.split(/\r\n|\n|\r/);
  if (cut && all.length > 1) all.pop();
  return all.filter((l) => l.trim());
};

/** The start of a file as records or lines. `cut`: the file goes on after this text. */
export function sampleHead(raw: string, cut: boolean): DropSample {
  const text = raw.replace(/^\uFEFF/, "").trimStart();
  const lines = completeLines(text, cut);
  if (text[0] === "{" || text[0] === "[") {
    const rows = text[0] === "{" ? jsonLines(lines) : null;
    if (rows) return { records: rows, lines: [], text: lines.join("\n") };
    const { records, end } = scanJson(text);
    return { records, lines: [], text: text.slice(0, end) };
  }
  const rows = lines.length > 1 ? tableRows(lines[0], lines.slice(1)) : null;
  const kept = lines.slice(0, MAX_LINES);
  return rows
    ? { records: rows, lines: [], text: kept.join("\n") }
    : { records: [], lines: kept, text: kept.join("\n") };
}

/**
 * A window from later in the file, whose first line is cut. Only line-based text is read there: `head` gives
 * the shape, and a list on one line or over many lines has no safe place to start.
 */
export function sampleLater(raw: string, head: DropSample): Pick<DropSample, "records" | "lines"> {
  const lines = completeLines(raw, true).slice(1);
  if (!lines.length) return { records: [], lines: [] };
  if (head.lines.length) return { records: [], lines: lines.slice(0, MAX_LINES) };
  const first = head.text.split("\n")[0];
  if (/^\s*[[{]/.test(first)) {
    if (!parseObject(first.trim())) return { records: [], lines: [] }; // not one record per line
    const rows = lines.slice(0, MAX_RECORDS).map((l) => parseObject(l.trim().replace(/,$/, "")));
    return { records: rows.filter((r) => r !== null).map(unwrapHit), lines: [] };
  }
  return { records: tableRows(first, lines) ?? [], lines: [] };
}
