import { describe, it, expect } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { parseSiemExport, type SiemEvent } from "../../src/analysis/siemImport.js";
import { parseSiemJsonLinesFile } from "../../src/analysis/siemJsonLinesFile.js";
import { DNS_RAISED_VARIANTS_MAX, DNS_VARIANTS_MAX, boundDnsVariants } from "../../src/analysis/dnsRecord.js";
import { createDnsVariantKeeper } from "../../src/analysis/dnsVariantPreGrade.js";

// #3765: boundDnsVariants folds a query's returned-value sets past DNS_VARIANTS_MAX into one overflow
// row BEFORE the shared aggregator's tagger pre-grade (#3727), so a rule on a folded returned address
// never saw it. A fast-flux name answers with many addresses across a day; one of them is known-bad.
// Synthetic data only: .example.test names, 10.x and 203.0.113.x addresses.

const RULES = compileRuleset({
  bad_answer: {
    any: [{ field: "description", contains: "203.0.113.66" }],
    severity: "High",
    mitre: ["T1071.004"],
    tags: ["c2"],
  },
  watched_range: {
    any: [{ field: "description", contains: "203.0.113.1" }],
    severity: "Medium",
    tags: ["watched"],
  },
  flux_name: {
    any: [{ field: "description", contains: "flux.example.test" }],
    severity: "Medium",
    tags: ["flux"],
  },
});
const scoped = <T>(fn: () => T | Promise<T>): Promise<T> =>
  runInImportPreGrade(createPreGrader(RULES), async () => fn());
const nothingMatches = <T>(fn: () => T | Promise<T>): Promise<T> =>
  runInImportPreGrade(
    createPreGrader(
      compileRuleset({
        none: { any: [{ field: "description", contains: "no-such-text" }], severity: "High" },
      }),
    ),
    async () => fn(),
  );

const sysmon22 = (query: string, answer: string, i: number): object => ({
  "@timestamp": `2026-03-01T${String(10 + (Math.floor(i / 3600) % 10)).padStart(2, "0")}:${String(
    Math.floor(i / 60) % 60,
  ).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}Z`,
  log_name: "Microsoft-Windows-Sysmon/Operational",
  computer_name: "WS-01",
  event_id: 22,
  event_data: {
    Image: "C:\\Program Files\\Browser\\browser.exe",
    ProcessId: "4242",
    QueryName: query,
    QueryStatus: "0",
    QueryResults: `::ffff:${answer};`,
  },
});
const ordinary = (query: string, n: number, from = 0): object[] =>
  Array.from({ length: n }, (_, i) => sysmon22(query, `10.0.${(i >> 8) & 255}.${i & 255}`, from + i));
const elastic = (rows: object[]): string => JSON.stringify(rows.map((r) => ({ _source: r })));
const others = (n: number): object[] =>
  Array.from({ length: n }, (_, i) => sysmon22(`host${i}.other.example.test`, `10.9.0.${i}`, i));

const carrying = (events: SiemEvent[], text: string): SiemEvent[] =>
  events.filter((e) => e.description.includes(text));
const overflowOf = (events: SiemEvent[], query: string): SiemEvent | undefined =>
  events.find((e) => e.description.includes(`[query: ${query}]`) && e.description.includes("[overflow:"));

describe("SIEM DNS variants past the bound are graded before they fold (#3765)", () => {
  const flux = [
    ...ordinary("cdn.example.test", DNS_VARIANTS_MAX + 16),
    sysmon22("cdn.example.test", "203.0.113.66", 99),
  ];

  it("a variant only a rule on its returned address raises is kept as its own row, High, and survives the cap", async () => {
    const text = elastic([...flux, ...others(20)]);
    // Without a scope: folded, nothing shows the address, and the cut keeps no High row.
    const plain = parseSiemExport(text, { maxEvents: 10 });
    expect(carrying(plain.events, "203.0.113.66")).toHaveLength(0);
    const graded = await scoped(() => parseSiemExport(text, { maxEvents: 10 }));
    const [bad] = carrying(graded.events, "203.0.113.66");
    expect(bad).toBeDefined();
    expect(bad.severity).toBe("High");
    expect(bad.taggerRaisedFrom).toBe("Low");
    expect(bad.mitreTechniques).toContain("T1071.004");
    expect(bad.description).not.toContain("[overflow:");
    // The ordinary over-bound variants still fold, exactly as before.
    const all = await scoped(() => parseSiemExport(text));
    expect(overflowOf(all.events, "cdn.example.test")?.count).toBe(16);
    expect(carrying(all.events, "[query: cdn.example.test]")).toHaveLength(DNS_VARIANTS_MAX + 2);
  });

  it("the disk SIEM JSON Lines read keeps it too", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dns-variant-pregrade-"));
    try {
      const path = join(dir, "dns.jsonl");
      await writeFile(path, [...flux, ...others(20)].map((r) => JSON.stringify(r)).join("\n"));
      const plain = await parseSiemJsonLinesFile(path, { maxEvents: 10 });
      expect(carrying(plain!.events, "203.0.113.66")).toHaveLength(0);
      const graded = await scoped(() => parseSiemJsonLinesFile(path, { maxEvents: 10 }));
      expect(carrying(graded!.events, "203.0.113.66")[0]?.severity).toBe("High");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rows no rule raises come out exactly as without a scope", async () => {
    const text = elastic([...flux, ...others(5)]);
    const plain = parseSiemExport(text);
    const graded = await nothingMatches(() => parseSiemExport(text));
    expect(JSON.stringify(graded)).toBe(JSON.stringify(plain));
  });

  it("a rule on the query name keeps nothing extra: the overflow row carries the name and is raised itself", async () => {
    const text = elastic(ordinary("flux.example.test", DNS_VARIANTS_MAX + 16));
    const plain = await nothingMatches(() => parseSiemExport(text));
    const graded = await scoped(() => parseSiemExport(text));
    expect(graded.events).toHaveLength(plain.events.length);
    expect(graded.events.map((e) => e.aggKey)).toEqual(plain.events.map((e) => e.aggKey));
    expect(overflowOf(graded.events, "flux.example.test")?.severity).toBe("Medium");
  });

  it("a kept variant joined to its connection is still the raised row", async () => {
    const conn = {
      "@timestamp": "2026-03-01T10:01:45Z",
      log_name: "Microsoft-Windows-Sysmon/Operational",
      computer_name: "WS-01",
      event_id: 3,
      event_data: {
        Image: "C:\\Program Files\\Browser\\browser.exe",
        ProcessId: "4242",
        Protocol: "tcp",
        Initiated: "true",
        SourceIp: "10.1.0.5",
        SourcePort: "50000",
        DestinationIp: "203.0.113.66",
        DestinationPort: "443",
      },
    };
    const graded = await scoped(() => parseSiemExport(elastic([...flux, conn]), { maxEvents: 5 }));
    const bad = carrying(graded.events, "203.0.113.66").filter((e) => e.description.includes("[query:"));
    expect(bad.length).toBeGreaterThan(0);
    // the join ran on the kept row: its key carries the connection outcome
    expect(bad.every((e) => !!e.aggKey?.includes("|conn:") && !!e.aggKey?.includes("203.0.113.66="))).toBe(
      true,
    );
    expect(bad.every((e) => e.severity === "High")).toBe(true);
  });

  it("a stronger answer grade than the name's own is kept; an answer graded no higher than the name folds", async () => {
    const text = elastic([
      ...ordinary("flux.example.test", DNS_VARIANTS_MAX + 4),
      sysmon22("flux.example.test", "203.0.113.66", 400), // High by its answer, Medium by its name
      sysmon22("flux.example.test", "203.0.113.150", 401), // Medium by both: nothing lost
    ]);
    const graded = await scoped(() => parseSiemExport(text));
    const [bad] = carrying(graded.events, "203.0.113.66");
    expect(bad?.severity).toBe("High");
    expect(carrying(graded.events, "203.0.113.150")).toHaveLength(0);
    const overflow = overflowOf(graded.events, "flux.example.test")!;
    expect(overflow.count).toBe(5);
    expect(overflow.severity).toBe("Medium");
  });

  it("a repeated raised variant past the bound stays one row", async () => {
    const text = elastic([...flux, sysmon22("cdn.example.test", "203.0.113.66", 200)]);
    const graded = await scoped(() => parseSiemExport(text));
    const bad = carrying(graded.events, "203.0.113.66");
    expect(bad).toHaveLength(1);
    expect(bad[0].count).toBe(2);
  });

  it("past the raised-variant bound, the overflow row carries the raise it folded", async () => {
    const raised = Array.from({ length: DNS_RAISED_VARIANTS_MAX + 3 }, (_, i) =>
      sysmon22("cdn.example.test", `203.0.113.1${String(i).padStart(2, "0")}`, 300 + i),
    );
    const text = elastic([...ordinary("cdn.example.test", DNS_VARIANTS_MAX + 4), ...raised]);
    const graded = await scoped(() => parseSiemExport(text));
    const query = carrying(graded.events, "[query: cdn.example.test]");
    // 64 ordinary + 64 raised + one overflow: the variant bound still holds.
    expect(query).toHaveLength(DNS_VARIANTS_MAX + DNS_RAISED_VARIANTS_MAX + 1);
    const overflow = overflowOf(graded.events, "cdn.example.test")!;
    expect(overflow.count).toBe(4 + 3);
    expect(overflow.severity).toBe("Medium");
    expect(overflow.taggerRaisedFrom).toBe("Low");
    expect(overflow.description).not.toContain("[returned:");
    expect(
      query.filter((e) => e.severity === "Medium" && !e.description.includes("[overflow:")),
    ).toHaveLength(DNS_RAISED_VARIANTS_MAX);
  });

  it("grading a variant leaves the row itself untouched", async () => {
    await scoped(() => {
      const keeper = createDnsVariantKeeper()!;
      expect(keeper).toBeDefined();
      const row = {
        timestamp: "2026-03-01T10:00:00Z",
        description:
          "Image=C:\\Program Files\\Browser\\browser.exe [query: cdn.example.test] [returned: 203.0.113.66]",
        severity: "Info" as const,
        mitre: [] as string[],
        aggKey: "dns|x:r00000000000000000000000000000000",
      };
      const before = JSON.stringify(row);
      const lost = keeper.lostRaise(row, {
        aggKey: "dns|x:r-overflow",
        description: "[overflow: none shown]",
      });
      expect(lost?.severity).toBe("High");
      expect(JSON.stringify(row)).toBe(before);
    });
  });

  it("no scope: no keeper, and boundDnsVariants folds as it always did", () => {
    expect(createDnsVariantKeeper()).toBeUndefined();
    const rows = Array.from({ length: DNS_VARIANTS_MAX + 1 }, (_, i) => ({
      aggKey: `dns|q:r${String(i).padStart(32, "0")}`,
      description: `[returned: 10.0.0.${i}]`,
    }));
    boundDnsVariants(rows, new Map());
    expect(rows.at(-1)!.aggKey).toBe("dns|q:r-overflow");
  });
});
