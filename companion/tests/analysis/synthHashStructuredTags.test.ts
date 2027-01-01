import { describe, it, expect } from "vitest";
import { computeSynthHash, type SynthHashInput } from "../../src/analysis/ai/synthesisInputs.js";
import { buildHostAliasIndex, type HostAliasIndex } from "../../src/analysis/hostAlias.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3214: the prompt row shows each event's structured tags (host, process←parent, network tuple,
// source count, sandbox, …). A change to one of those facts, with the description unchanged, is a
// change the model reads — so the skip-if-unchanged hash must change too.

const BASE: ForensicEvent = {
  id: "e1",
  timestamp: "2026-01-01T00:00:00.000Z",
  description: "Process created on WS-A",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS-A",
  processName: "powershell.exe",
  parentName: "excel.exe",
  srcIp: "198.51.100.10",
  dstIp: "198.51.100.20",
  port: 443,
  sources: ["a.csv"],
};

function input(e: ForensicEvent, aliasIndex?: HostAliasIndex): SynthHashInput {
  return {
    scopedEvents: [e],
    iocs: [],
    scope: { mode: "all" } as never,
    markers: [],
    blocks: {} as never,
    observationsBlock: "",
    ...(aliasIndex ? { aliasIndex } : {}),
  };
}

const hash = (e: ForensicEvent, aliasIndex?: HostAliasIndex) => computeSynthHash(input(e, aliasIndex));

describe("computeSynthHash — structured tags the prompt shows (#3214)", () => {
  it("is stable for identical inputs", () => {
    expect(hash({ ...BASE })).toBe(hash({ ...BASE }));
  });

  it.each<[string, Partial<ForensicEvent>]>([
    ["parentName", { parentName: "winword.exe" }],
    ["processName", { processName: "cmd.exe" }],
    ["asset", { asset: "WS-B" }],
    ["dstIp", { dstIp: "198.51.100.30" }],
    ["port", { port: 8443 }],
    ["srcIp", { srcIp: "198.51.100.11" }],
    ["sources 1 → 2", { sources: ["a.csv", "b.csv"] }],
  ])("changes when only %s changes", (_name, change) => {
    expect(hash({ ...BASE, ...change })).not.toBe(hash(BASE));
  });

  it("resolves the host through the alias index, as the prompt does", () => {
    const merged = buildHostAliasIndex([], { "ws-a-old": "ws-a" });
    // Two spellings of one host render the same tag, so they hash the same.
    expect(hash({ ...BASE, asset: "ws-a-old" }, merged)).toBe(hash({ ...BASE, asset: "ws-a" }, merged));
    // A changed alias mapping changes what the model reads, so it changes the hash.
    const other = buildHostAliasIndex([], { "ws-a-old": "ws-b" });
    expect(hash({ ...BASE, asset: "ws-a-old" }, merged)).not.toBe(
      hash({ ...BASE, asset: "ws-a-old" }, other),
    );
  });

  // #4149: the prompt row says how many records it stands for and until when.
  it("changes when a folded row's count or last time changes, and not for a single record", () => {
    const folded = { ...BASE, count: 2, endTimestamp: "2026-01-01T01:00:00.000Z" };
    expect(hash(folded)).not.toBe(hash(BASE));
    expect(hash({ ...folded, count: 30 })).not.toBe(hash(folded));
    expect(hash({ ...folded, endTimestamp: "2026-01-01T05:00:00.000Z" })).not.toBe(hash(folded));
    expect(hash({ ...BASE, count: 1 })).toBe(hash(BASE));
  });

  it("grows linearly with the scoped timeline (no per-row blow-up from rendering the tags)", () => {
    // Rows with a command line: the command-line and destination renders are the costly tags.
    // Each run has its own command text: masked text is remembered, so a repeat would time the memory.
    const rows = (n: number, run: string) =>
      Array.from({ length: n }, (_, i) => ({
        ...BASE,
        id: `e${i}`,
        port: 1000 + (i % 500),
        commandLine: `powershell.exe -NoProfile -File C:\\Windows\\Temp\\${run}${i}.ps1 -Url https://example.test/p${i}`,
      }));
    const time = (n: number, run: string) => {
      const events = rows(n, run);
      const started = performance.now();
      computeSynthHash({ ...input(BASE), scopedEvents: events });
      return performance.now() - started;
    };
    time(2_000, "warm"); // warm the JIT so the small run is not measured cold
    const small = time(2_000, "small");
    const large = time(20_000, "large");
    // A ratio, not a wall-clock bound: absolute times swing with machine load.
    expect(large).toBeLessThan(Math.max(small, 1) * 25);
  });
});
