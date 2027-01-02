// GUARDRAIL: one field of an unexpected kind does not cost the rest of its record, or any other.
//
// An importer meets a field as another kind than its example: a list where a name was, a number as
// text, a 100 kB value. For every sample of importSamples.ts whose records can be taken apart (JSON,
// NDJSON, CSV, TSV), one file holds one record per field; record j gets field j replaced. Every record
// must still be there, found by its own address or time, and no text may gain "[object Object]",
// "undefined" or "NaN" that the clean file did not have.
//
// importShapesKnown.json lists the fields whose record is lost today, with how. It only shrinks: a
// listed field whose record survives fails.
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startImportHarness, type ImportHarness, type Parsed } from "./importHarness.js";
import { at } from "./importSampleKit.js";
import { IMPORT_SAMPLES, VARIANT_SAMPLES, sampleId, type ImportSample, type Row } from "./importSamples.js";

const LONG = "A".repeat(100_000);
const JSON_KINDS: Readonly<Record<string, unknown>> = {
  null: null,
  boolean: true,
  number: 42,
  array: [null, 7, {}],
  object: { nested: { x: 1 } },
  "empty string": "",
  "100 kB string": LONG,
  "number as a string": "42",
  "far future": "9999-12-31T23:59:59Z",
  "NaN text": "NaN",
  "prototype keys": JSON.parse('{"__proto__":{"a":1},"constructor":{"prototype":{"b":2}}}'),
};
const CELL_KINDS: Readonly<Record<string, string>> = {
  "empty string": "",
  "100 kB string": LONG,
  "number as a string": "42",
  "far future": "9999-12-31T23:59:59Z",
  "NaN text": "NaN",
  "boolean text": "true",
  "list text": "[1,2]",
};
const JUNK_TEXT = /\[object Object\]|\bundefined\b|\bNaN\b/g;
/** "NaN" is what the analyst's file said when it is the value put in. */
const junkIn = (kind: string, text: string): string[] =>
  (text.match(JUNK_TEXT) ?? []).filter((m) => !(kind === "NaN text" && m === "NaN"));

export interface Broken {
  readonly text: string;
  /** The field each record had replaced. */
  readonly fields: readonly string[];
}

type Path = readonly (string | number)[];

/** Every field of a record, objects and lists included: each can arrive as another kind. */
function paths(value: unknown, at: Path = []): Path[] {
  if (!value || typeof value !== "object") return [];
  const entries = Array.isArray(value)
    ? value.slice(0, 1).map((v, i) => [i, v] as const)
    : Object.entries(value);
  return entries.flatMap(([k, v]) => [[...at, k], ...paths(v, [...at, k])]);
}

function replaced(record: unknown, path: Path, value: unknown): unknown {
  const [head, ...rest] = path;
  const copy = (Array.isArray(record) ? [...record] : { ...(record as object) }) as Record<
    string | number,
    unknown
  >;
  copy[head] = rest.length ? replaced(copy[head], rest, value) : value;
  return copy;
}

/** The list of the file's records: an array of `length` objects, wherever the document keeps it. */
function recordList(doc: unknown, length: number): unknown[] | null {
  if (Array.isArray(doc) && doc.length === length && doc.every((r) => r && typeof r === "object")) return doc;
  if (!doc || typeof doc !== "object") return null;
  for (const v of Object.values(doc)) {
    const found = recordList(v, length);
    if (found) return found;
  }
  return null;
}

const CELL = /("(?:[^"]|"")*"|[^,]*)(,|$)/y;
function cellsOf(line: string, tab: boolean): string[] {
  if (tab) return line.split("\t");
  const out: string[] = [];
  CELL.lastIndex = 0;
  for (;;) {
    const m = CELL.exec(line)!;
    out.push(m[1]);
    if (!m[2]) return out;
  }
}

const rowsFor = (n: number): Row[] =>
  Array.from({ length: n }, (_, i) => ({
    host: "ACME-WS01",
    addr: `203.0.${100 + (i >> 8)}.${i % 256}`,
    minute: 10 + i,
  }));

/** The file with field j of record j replaced, or null where the sample's records cannot be taken apart. */
export function broken(s: ImportSample, value: unknown): (() => Broken | null) | null {
  if (s.form === "lines" || s.form === "document") return null;
  const probe = s.render(rowsFor(2));
  const tabbed = s.form === "tsv";
  if (s.form === "csv" || tabbed) {
    const lines = probe.split("\n").filter(Boolean);
    const head = lines.length - 2;
    if (head < 1) return null;
    const names = cellsOf(lines[head - 1], tabbed);
    return () => {
      const all = s.render(rowsFor(names.length)).split("\n").filter(Boolean);
      const body = all.slice(head).map((line, j) => {
        const cells = cellsOf(line, tabbed);
        const cell = String(value);
        cells[j] = tabbed ? cell : `"${cell.replaceAll('"', '""')}"`;
        return cells.join(tabbed ? "\t" : ",");
      });
      return { text: [...all.slice(0, head), ...body].join("\n") + "\n", fields: names };
    };
  }
  const first = probe.split("\n")[0];
  const documents = (text: string): unknown[] | null => {
    if (s.form === "ndjson")
      return text
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as unknown);
    return recordList(JSON.parse(text), text === probe ? 2 : fieldCount);
  };
  let fieldCount = 2;
  let sample: unknown[] | null;
  try {
    if (s.form === "ndjson") JSON.parse(first);
    sample = documents(probe);
  } catch {
    return null;
  }
  if (!sample || sample.length !== 2) return null;
  const fields = paths(sample[0]);
  return () => {
    fieldCount = fields.length;
    const text = s.render(rowsFor(fields.length));
    const names = fields.map((p) => p.join("."));
    if (s.form === "ndjson") {
      const lines = text.split("\n").filter(Boolean);
      return {
        text:
          lines.map((l, j) => JSON.stringify(replaced(JSON.parse(l), fields[j], value))).join("\n") + "\n",
        fields: names,
      };
    }
    const doc = JSON.parse(text) as unknown;
    const list = recordList(doc, fields.length);
    if (!list) return null;
    list.forEach((record, j) => (list[j] = replaced(record, fields[j], value)));
    return { text: JSON.stringify(doc), fields: names };
  };
}

/** How many records the events stand for: two that became alike are merged, not lost. */
const represented = (p: Parsed): number => p.events.reduce((n, e) => n + (e.count ?? 1), 0);

const textOf = (p: Parsed): string => JSON.stringify([p.events, p.iocs]);

/** Which records of the clean file can be found by their own address or time, and are they still there. */
function present(p: Parsed, n: number): boolean[] {
  const all = textOf(p);
  const times = new Set(p.events.map((e) => e.timestamp?.slice(11, 16)));
  return rowsFor(n).map(
    (r) =>
      new RegExp(`${r.addr.replaceAll(".", "\\.")}(?!\\d)`).test(all) ||
      times.has(at(r).toISOString().slice(11, 16)),
  );
}

const known = JSON.parse(readFileSync(new URL("./importShapesKnown.json", import.meta.url), "utf8")) as {
  lost: Record<string, string>;
};

export function importShapes(part: number, parts: number): void {
  const samples = [...IMPORT_SAMPLES, ...VARIANT_SAMPLES].filter((_, i) => i % parts === part);

  describe(`a field of an unexpected kind, in every import format, part ${part + 1} of ${parts}`, () => {
    let harness: ImportHarness;
    beforeAll(async () => {
      harness = await startImportHarness();
    }, timeBudget(60_000));
    afterAll(() => harness?.stop());

    it(
      "leaves every record, and no junk text",
      async () => {
        const problems: string[] = [];
        const junk: string[] = [];
        const lost = new Map<string, string>();
        let asked = 0;
        for (const s of samples) {
          let clean: { records: boolean[]; junk: number; total: number } | null = null;
          const kinds = s.form === "csv" || s.form === "tsv" ? CELL_KINDS : JSON_KINDS;
          for (const [kind, value] of Object.entries(kinds)) {
            const make = broken(s, value);
            if (!make) break;
            const made = make();
            if (!made) break;
            const { text, fields } = made;
            if (!clean) {
              const p = await harness.parse(s, s.render(rowsFor(fields.length)));
              clean = {
                records: present(p, fields.length),
                junk: junkIn("", textOf(p)).length,
                total: represented(p),
              };
            }
            asked++;
            let p: Parsed;
            try {
              p = await harness.parse(s, text);
            } catch (err) {
              problems.push(
                `${sampleId(s)}, ${kind}: the whole file failed: ${(err as Error).message.slice(0, 120)}`,
              );
              continue;
            }
            const now = present(p, fields.length);
            const dropped = (p.counts.dropped ?? 0) + Object.values(p.skipped).reduce((a, b) => a + b, 0);
            fields.forEach((field, j) => {
              if (clean!.records[j] && !now[j] && represented(p) < clean!.total)
                lost.set(`${sampleId(s)} ${field}`, dropped ? "counted" : "without a word");
            });
            const found = textOf(p);
            if (junkIn(kind, found).length > clean.junk) {
              const where = /.{0,60}(\[object Object\]|\bundefined\b|\bNaN\b).{0,20}/.exec(found)?.[0];
              junk.push(`${sampleId(s)}, ${kind}: ${where}`);
            }
          }
        }
        expect(problems).toEqual([]);
        expect(junk).toEqual([]);
        expect([...lost].filter(([k]) => !known.lost[k]).map(([k, how]) => `${k}: lost ${how}`)).toEqual([]);
        const ids = new Set(samples.map(sampleId));
        expect(Object.keys(known.lost).filter((k) => ids.has(k.split(" ")[0]) && !lost.has(k))).toEqual([]);
        expect(asked).toBeGreaterThan(samples.length * 3);
      },
      timeBudget(150_000),
    );
  });
}
