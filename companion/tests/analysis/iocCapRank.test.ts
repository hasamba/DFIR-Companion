import { describe, it, expect } from "vitest";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { noteIocRank, rankedIocs, trimRankedIocSink, type SiemIoc } from "../../src/analysis/iocSink.js";
import {
  parseVelociraptorJson,
  parseVelociraptorJsonProgress,
  vrBulkInternals,
} from "../../src/analysis/velociraptorImport.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";
import { runVelociraptorBulk, type BulkImportSink } from "../../src/analysis/ingest/velociraptorBulk.js";

// #3432 — the Velociraptor import kept the FIRST 5000 IOCs in file order, so Info rows read early
// filled the cap and a Critical THOR alert later in the file lost its file path and hashes.
// All data synthetic.

const ioc = (value: string): [string, SiemIoc] => [`file:${value}`, { type: "file", value }];

describe("ranked IOC cap helpers (#3432)", () => {
  it("under the cap the sink comes back unchanged and in order", () => {
    const sink = new Map([ioc("a"), ioc("b"), ioc("c")]);
    const rank = new Map<string, number>();
    noteIocRank(rank, ["file:c"], "Critical");
    expect(rankedIocs(sink, rank, 3).map((i) => i.value)).toEqual(["a", "b", "c"]);
  });

  it("on overflow keeps the most severe first, survivors in first-seen order", () => {
    const sink = new Map([ioc("a"), ioc("b"), ioc("c"), ioc("d")]);
    const rank = new Map<string, number>();
    noteIocRank(rank, ["file:a", "file:b"], "Info");
    noteIocRank(rank, ["file:d"], "Critical");
    noteIocRank(rank, ["file:c"], "Medium");
    expect(rankedIocs(sink, rank, 2).map((i) => i.value)).toEqual(["c", "d"]);
  });

  it("an unranked IOC counts as Info and a later, better sighting raises the rank", () => {
    const sink = new Map([ioc("a"), ioc("b"), ioc("c")]);
    const rank = new Map<string, number>();
    noteIocRank(rank, ["file:b"], "Info");
    noteIocRank(rank, ["file:b"], "High");
    noteIocRank(rank, ["file:b"], "Low"); // never lowers it again
    noteIocRank(rank, ["file:c"], "Low");
    expect(rankedIocs(sink, rank, 2).map((i) => i.value)).toEqual(["b", "c"]);
  });

  it("trimRankedIocSink drops the losers from the sink and the rank map", () => {
    const sink = new Map([ioc("a"), ioc("b"), ioc("c")]);
    const rank = new Map<string, number>();
    noteIocRank(rank, ["file:a"], "Info");
    noteIocRank(rank, ["file:c"], "Critical");
    trimRankedIocSink(sink, rank, 1);
    expect([...sink.keys()]).toEqual(["file:c"]);
    expect([...rank.keys()]).toEqual(["file:c"]);
  });
});

const SHA = "a".repeat(64);
const DLL = "C:\\ProgramData\\Temp\\evil.dll";

function infoRow(i: number) {
  return {
    _Source: "Windows.Search.FileFinder",
    OSPath: `C:\\data\\f${i}.txt`,
    Size: 10,
    Hash: { SHA256: (i + 1).toString(16).padStart(64, "0") },
  };
}
const thorRow = {
  _Source: "Generic.Scanner.ThorZIP/ThorResultsJson",
  level: "Alert",
  module: "Filescan",
  message: "Malware file found",
  scanid: "S-test",
  log_version: "v2",
  hostname: "WKS-001",
  time: "2026-12-01T10:00:00Z",
  file: DLL,
  sha256: SHA,
};
const rows = [...Array.from({ length: 6000 }, (_, i) => infoRow(i)), thorRow];

function expectThorIocs(iocs: SiemIoc[]) {
  expect(iocs).toHaveLength(5000);
  expect(iocs.some((i) => i.type === "file" && i.value === DLL)).toBe(true);
  expect(iocs.some((i) => i.type === "hash" && i.value === SHA)).toBe(true);
}

describe("Velociraptor import keeps a late Critical alert's IOCs past the cap (#3432)", () => {
  it("whole-file parse", () => {
    const r = parseVelociraptorJson(JSON.stringify(rows));
    expectThorIocs(r.iocs);
    const thorKey = r.iocs.find((i) => i.value === DLL)?.sourceAggKeys?.[0];
    expect(r.events.some((e) => e.aggKey === thorKey && e.severity === "Critical")).toBe(true);
  });

  it("chunked async parse", async () => {
    const r = await parseVelociraptorJsonProgress(JSON.stringify(rows));
    expectThorIocs(r.iocs);
  });

  it("bulk driver, across batches", async () => {
    const sink: BulkImportSink = {
      minBytes: 0,
      batchRows: 500,
      async beginRun() {
        return 0;
      },
      async rollback() {
        return { forensic: 0, super: 0, tags: 0 };
      },
      async appendForensic(_c, events) {
        return events.length;
      },
      async appendSuper(_c, events: ForensicEvent[]) {
        return { retained: events.length, evicted: { count: 0, setAside: 0, from: "", to: "" } };
      },
      async openTagger() {
        return null;
      },
      async forensicMinSeverity() {
        return "Info";
      },
      log() {},
    };
    const res = await runVelociraptorBulk(
      sink,
      "c1",
      rows.map((r) => JSON.stringify(r)).join("\n") + "\n",
      { label: "hunt.json", idPrefix: "34", importedAt: "2026-12-09T00:00:00.000Z", velociraptor: {} },
      "forensic",
    );
    const iocs = res!.iocs;
    expect(iocs).toHaveLength(5000);
    const dll = iocs.find((i) => i.type === "file" && i.value === DLL);
    expect(dll?.extractedFrom?.length).toBe(1);
    expect(iocs.some((i) => i.type === "hash" && i.value === SHA)).toBe(true);
  });
});

describe("IOC rank is settled after collector lineage (#3432 review)", () => {
  const ev = (severity: MappedEvent["severity"], origin?: "collector"): MappedEvent => ({
    timestamp: "",
    description: "x",
    severity,
    mitre: [],
    aggKey: `k-${severity}-${origin ?? ""}`,
    ...(origin ? { origin } : {}),
  });

  it("a row later claimed as the collector's own activity ranks none of its IOCs", () => {
    const ctx = vrBulkInternals.newVrCtx({});
    const claimed = ev("High");
    ctx.iocRankPending.push({ keys: ["file:tool"], m: claimed }, { keys: ["file:real"], m: ev("Medium") });
    // What lineage resolution does to a claimed row: Info, collector origin, on the same object.
    claimed.severity = "Info";
    claimed.origin = "collector";
    vrBulkInternals.settleIocRanks(ctx);
    expect(ctx.iocRank.has("file:tool")).toBe(false);
    expect(ctx.iocRank.get("file:real")).toBe(2);
    expect(ctx.iocRankPending).toHaveLength(0);
  });
});
