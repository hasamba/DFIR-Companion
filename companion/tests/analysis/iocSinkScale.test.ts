import { describe, it, expect } from "vitest";
import { mergeRowIocs, trimRankedIocSink, type SiemIoc } from "../../src/analysis/iocSink.js";

// #4032: one value in many rows made every row search and copy the value's whole link list.

type Sink = Map<string, SiemIoc>;
const ADDRESS = "ip:203.0.113.7";
const row = (over: Partial<SiemIoc> = {}): Sink =>
  new Map([[ADDRESS, { type: "ip", value: "203.0.113.7", ...over }]]);
const linksOf = (sink: Sink) => sink.get(ADDRESS)?.sourceAggKeys;
const fill = (sink: Sink, from: number, to: number) => {
  for (let i = from; i < to; i++) mergeRowIocs(sink, row(), `k${i}`);
};
const names = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => `k${from + i}`);

// The merge as it was before #4032, kept as the reference for the output.
function referenceMerge(fileSink: Sink, rowSink: Sink, aggKey?: string): void {
  for (const [key, ioc] of rowSink) {
    const existing = fileSink.get(key);
    const keys = existing?.sourceAggKeys ?? [];
    const nextKeys = aggKey && !keys.includes(aggKey) ? [...keys, aggKey] : keys;
    const { provenance: _dropped, ...base } = existing ?? ioc;
    const provenance = existing
      ? existing.provenance && ioc.provenance
        ? existing.provenance
        : undefined
      : ioc.provenance;
    const note = existing ? (existing.note ?? ioc.note) : ioc.note;
    fileSink.set(key, {
      ...base,
      ...(note ? { note } : {}),
      ...(provenance ? { provenance } : {}),
      ...(nextKeys.length ? { sourceAggKeys: nextKeys } : {}),
    });
  }
}

describe("mergeRowIocs with one value in many rows (#4032)", () => {
  // The time limit is the assertion: the old merge took about 27 s here, this one well under 1 s.
  it("links 50,000 rows to one address without slowing down", () => {
    const sink: Sink = new Map();
    fill(sink, 0, 50_000);
    fill(sink, 0, 50_000); // every key again: nothing is added twice
    expect(linksOf(sink)).toEqual(names(0, 50_000));
  }, 5_000);

  it("gives the same entries, in the same order, as the old merge", () => {
    const run = (merge: typeof mergeRowIocs): [string, SiemIoc][] => {
      const sink: Sink = new Map();
      const rank = new Map<string, number>();
      for (let i = 0; i < 1200; i++) {
        const rows: Sink = new Map();
        for (const n of [i % 3, i % 7, 10 + (i % 400)])
          rows.set(`domain:d${n}.example`, {
            type: "domain",
            value: `d${n}.example`,
            ...(i % 5 === 0 ? { note: `note ${i}` } : {}),
            ...(i < 200 ? { provenance: "client-reported" as const } : {}),
          });
        merge(sink, rows, i % 11 === 0 ? undefined : `k${(i * 7) % 900}`);
        const first = sink.get("domain:d0.example")!;
        // What importers do between merges: rewrite the links, cut them back, evict and see again.
        if (i === 500)
          sink.set("domain:d0.example", {
            ...first,
            sourceAggKeys: first.sourceAggKeys!.map((k) => (k === "k7" ? "renamed" : k)),
          });
        if (i === 700)
          sink.set("domain:d0.example", { ...first, sourceAggKeys: first.sourceAggKeys!.slice(0, 90) });
        if (i === 900) trimRankedIocSink(sink, rank, 2);
      }
      return [...sink];
    };
    const now = run(mergeRowIocs);
    expect(now).toEqual(run(referenceMerge));
    expect(Math.max(...now.map(([, c]) => c.sourceAggKeys?.length ?? 0))).toBeGreaterThan(200);
  });

  it("never changes a list that came from a caller", () => {
    const given = names(0, 100);
    const sink: Sink = new Map([[ADDRESS, { type: "ip", value: "203.0.113.7", sourceAggKeys: given }]]);
    fill(sink, 100, 200);
    expect(given).toEqual(names(0, 100));
    expect(linksOf(sink)).toEqual(names(0, 200));
  });

  it("keeps two sinks apart when one is merged into the other", () => {
    const a: Sink = new Map();
    fill(a, 0, 100);
    const b: Sink = new Map();
    mergeRowIocs(b, a);
    fill(a, 100, 150); // a grows before b writes anything of its own
    expect(linksOf(b)).toEqual(names(0, 100));
    fill(b, 500, 510);
    expect(linksOf(b)).toEqual([...names(0, 100), ...names(500, 510)]);
    expect(linksOf(a)).toEqual(names(0, 150));
  });

  it("does not write into another sink's list when a caller moved the entry itself", () => {
    const a: Sink = new Map();
    fill(a, 0, 100);
    const b: Sink = new Map(a);
    fill(b, 500, 510);
    expect(linksOf(a)).toEqual(names(0, 100));
  });
});
