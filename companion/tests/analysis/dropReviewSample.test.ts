import { describe, expect, it } from "vitest";
import { sampleHead, sampleLater } from "../../src/analysis/dropReviewSample.js";

// #4334: a file's first bytes, cut at the end of a record. Invented records only.
const rec = (n: number) => ({ id: n, text: 'a "quoted" } brace', nested: { list: [{ x: 1 }] } });
const cutAt = (s: string, share = 0.7): string => s.slice(0, Math.floor(s.length * share));

describe("the start of a dropped file, as complete records", () => {
  const rows = Array.from({ length: 10 }, (_, i) => rec(i));
  it.each([
    ["JSON Lines", rows.map((r) => JSON.stringify(r)).join("\n")],
    ["a JSON list on one line", JSON.stringify(rows)],
    ["a pretty-printed JSON list", JSON.stringify(rows, null, 2)],
    ["a wrapped list", JSON.stringify({ next: null, Records: rows })],
    ["values one after the other", rows.map((r) => JSON.stringify(r, null, 2)).join("\n")],
    [
      "Elastic hits",
      JSON.stringify({
        took: 1,
        hits: { total: 10, hits: rows.map((_source) => ({ _index: "i", _source })) },
      }),
    ],
  ])("%s: whole, then cut in the middle", (_name, text) => {
    const whole = sampleHead(text, false).records;
    expect(whole).toHaveLength(10);
    expect(whole[3]).toMatchObject(rec(3));
    const part = sampleHead(cutAt(text), true).records;
    expect(part.length).toBeGreaterThan(3);
    expect(part.length).toBeLessThan(10);
    expect(part.at(-1)).toMatchObject(rec(part.length - 1));
  });

  it("reads a table's rows by column name, without the row the cut went through", () => {
    const csv = 'Time,Host,Message\n1,ws-a,"one, two"\n2,ws-b,three\n3,ws';
    expect(sampleHead(csv, true).records).toEqual([
      { Time: "1", Host: "ws-a", Message: "one, two" },
      { Time: "2", Host: "ws-b", Message: "three" },
    ]);
  });

  it("keeps plain text as lines, and never reads a cut line", () => {
    const s = sampleHead("\uFEFFline one, with, commas here\nline two\nline thr", true);
    expect(s).toMatchObject({ records: [], lines: ["line one, with, commas here", "line two"] });
  });

  it("gives nothing for text that only starts like JSON", () => {
    expect(sampleHead('{"a": 1, "b": [', true).records).toEqual([]);
    expect(sampleHead("[2026-01-02] service started\n[2026-01-02] ready\n", false).records).toEqual([]);
    expect(sampleHead("", false)).toEqual({ records: [], lines: [], text: "" });
  });
});

describe("a window from later in the file", () => {
  it("reads whole lines in the shape of the start", () => {
    const jsonl = sampleHead('{"a":1}\n{"a":2}\n', false);
    expect(sampleLater('"a":7}\n{"a":8}\n{"a":9}\n{"a":1', jsonl).records).toEqual([{ a: 8 }, { a: 9 }]);
    const csv = sampleHead("A,B,C\n1,2,3\n", false);
    expect(sampleLater("8,9\n4,5,6\n7,", csv).records).toEqual([{ A: "4", B: "5", C: "6" }]);
    const text = sampleHead("first line\nsecond line\n", false);
    expect(sampleLater("rest\nwhole line\ncu", text).lines).toEqual(["whole line"]);
  });
});
