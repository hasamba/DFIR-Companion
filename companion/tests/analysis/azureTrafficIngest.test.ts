import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";
import { cutAtLimitFromDebug } from "../../src/analysis/importMeta.js";
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { egressRow, ipRow, jsonl, netRow, pub, topologyRow } from "../helpers/azureTrafficFixtures.js";

// #3693 end to end: the Azure traffic analytics import through the real pipeline, with a record ledger.

async function makePipeline(withSuper = false, superMax?: number) {
  const root = await mkdtemp(join(tmpdir(), "dfir-nta-ingest-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const superTimelineStore = withSuper ? new SuperTimelineStore(cases, superMax) : undefined;
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    ...(superTimelineStore ? { superTimelineStore } : {}),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { pipeline, root, superTimelineStore };
}

/** Run `fn` with DFIR_MAX_EVENTS set, restoring it after. */
async function withCap<T>(cap: string, fn: () => Promise<T>): Promise<T> {
  const prev = process.env.DFIR_MAX_EVENTS;
  process.env.DFIR_MAX_EVENTS = cap;
  try {
    return await fn();
  } finally {
    if (prev === undefined) delete process.env.DFIR_MAX_EVENTS;
    else process.env.DFIR_MAX_EVENTS = prev;
  }
}

const superRows = async (store: SuperTimelineStore) =>
  (await store.collect("c1", (e) => e)).filter((e) => e.sources?.includes("Azure traffic analytics"));

const opts = (idPrefix: string) => ({
  label: `${idPrefix}.jsonl`,
  idPrefix,
  importedAt: "2026-03-02T00:00:00Z",
});
const lastNote = (s: InvestigationState): string => s.timeline[s.timeline.length - 1]?.description ?? "";
const GIB = 1024 ** 3;

const FILE = jsonl([
  netRow(),
  netRow({ FlowStatus: "Denied", SubType: "FlowLog", MacAddress: "00-11-22-33-44-77" }),
  egressRow([pub("198.51.100.7", 3 * GIB, 1000), pub("198.51.100.8", 50, 60)]),
  netRow({ SubType: "StatusMessage", SrcIp: "", DestIp: "" }),
  ipRow({ Ip: "203.0.113.90", ThreatType: "C2", ThreatDescription: "controller" }),
  ipRow(),
  topologyRow(),
]);

describe("Azure traffic analytics import (#3693)", () => {
  it("lands graded flows, the threat IOC and a note that names every skipped kind of row", async () => {
    const { pipeline } = await makePipeline();
    const state = await pipeline.importAzureTraffic("c1", FILE, opts("t1"));
    const exfil = state.forensicTimeline.find((e) => e.dstIp === "198.51.100.7");
    expect(exfil?.severity).toBe("High");
    expect(exfil?.transfer).toMatchObject({ kind: "flow", sent: 3 * GIB, received: 1000 });
    expect(exfil?.sources).toEqual(["Azure traffic analytics"]);
    expect(state.forensicTimeline.find((e) => e.dstIp === "203.0.113.90")?.severity).toBe("Medium");
    expect(state.iocs.map((i) => i.value)).toEqual(["203.0.113.90"]);
    expect(state.iocs[0].note).toBe("C2: controller");
    const note = lastNote(state);
    expect(note).toContain("Azure traffic analytics import:");
    expect(note).toContain("1 status row(s) skipped");
    expect(note).toContain("1 NTATopologyDetails row(s) skipped (reference data)");
    expect(note).toContain("1 NTAIpDetails row(s) without a threat type (reference data)");
  });

  it("the same file twice adds nothing the second time (no doubled bytes)", async () => {
    const { pipeline } = await makePipeline();
    await pipeline.importAzureTraffic("c1", FILE, opts("t1"));
    const second = await pipeline.importAzureTraffic("c1", FILE, opts("t2"));
    // 4 flow pairs + 1 threat row are ledger records.
    expect(lastNote(second)).toContain("5 duplicate record(s) skipped");
    const exfil = second.forensicTimeline.filter((e) => e.dstIp === "198.51.100.7");
    expect(exfil).toHaveLength(1);
    expect(exfil[0].transfer?.sent).toBe(3 * GIB);
  });

  it("a pair dropped at the cap is new on a later import, though its sibling pair was kept", async () => {
    const sibling = jsonl([egressRow([pub("198.51.100.7", 3 * GIB, 0), pub("198.51.100.8", 1, 1)])]);
    // DFIR_MAX_EVENTS is the cap; set it to 1 for the first import only.
    const prev = process.env.DFIR_MAX_EVENTS;
    process.env.DFIR_MAX_EVENTS = "1";
    try {
      const { pipeline } = await makePipeline();
      const capped = await pipeline.importAzureTraffic("c1", sibling, opts("t1"));
      expect(capped.forensicTimeline.filter((e) => e.dstIp).map((e) => e.dstIp)).toEqual(["198.51.100.7"]);
      delete process.env.DFIR_MAX_EVENTS;
      const second = await pipeline.importAzureTraffic("c1", sibling, opts("t2"));
      expect(lastNote(second)).toContain("1 duplicate record(s) skipped");
    } finally {
      if (prev === undefined) delete process.env.DFIR_MAX_EVENTS;
      else process.env.DFIR_MAX_EVENTS = prev;
    }
  });

  it("an ordinary flow group past the cap goes to the super-timeline, not the forensic timeline (#3725)", async () => {
    const file = jsonl([
      egressRow([pub("198.51.100.7", 3 * GIB, 0)]),
      netRow({ DestIp: "10.20.3.1" }),
      netRow({ DestIp: "10.20.3.2" }),
    ]);
    await withCap("1", async () => {
      const { pipeline, superTimelineStore } = await makePipeline(true);
      const debug = createImportDebugRecorder();
      const state = await pipeline.importAzureTraffic("c1", file, { ...opts("t1"), debug });
      // They are searchable, so the last-import line must not call them missing from both timelines.
      expect(cutAtLimitFromDebug(debug)).toBeUndefined();
      expect(state.forensicTimeline.filter((e) => e.dstIp).map((e) => e.dstIp)).toEqual(["198.51.100.7"]);
      const rows = await superRows(superTimelineStore!);
      expect(rows.map((e) => e.dstIp).sort()).toEqual(["10.20.3.1", "10.20.3.2"]);
      expect(rows.every((e) => e.severity === "Info" && e.description.includes("10.20.3."))).toBe(true);
      expect(rows.every((e) => e.sourceScreenshots.includes("t1.jsonl"))).toBe(true);
      const note = lastNote(state);
      expect(note).toContain(
        "2 Info flow group(s) over the event cap (DFIR_MAX_EVENTS) sent to the super-timeline",
      );
      // The same file again: every record is already in the case, nothing is appended twice.
      const second = await pipeline.importAzureTraffic("c1", file, opts("t2"));
      expect(lastNote(second)).toContain("3 duplicate record(s) skipped");
      expect(await superRows(superTimelineStore!)).toHaveLength(2);
    });
  });

  it("over-cap groups still count when the cap keeps nothing (an overflow-only import)", async () => {
    await withCap("0.5", async () => {
      const { pipeline, superTimelineStore } = await makePipeline(true);
      const state = await pipeline.importAzureTraffic(
        "c1",
        jsonl([netRow({ DestIp: "10.20.3.1" })]),
        opts("t1"),
      );
      expect(state.forensicTimeline).toHaveLength(0);
      expect(await superRows(superTimelineStore!)).toHaveLength(1);
      expect(lastNote(state)).toContain("1 Info flow group(s) over the event cap");
      const second = await pipeline.importAzureTraffic(
        "c1",
        jsonl([netRow({ DestIp: "10.20.3.1" })]),
        opts("t2"),
      );
      expect(lastNote(second)).toContain("1 duplicate record(s) skipped");
    });
  });

  it("a minimum-severity floor on a graded import drops the Info overflow too", async () => {
    const file = jsonl([egressRow([pub("198.51.100.7", 3 * GIB, 0)]), netRow({ DestIp: "10.20.3.1" })]);
    await withCap("1", async () => {
      const { pipeline, superTimelineStore } = await makePipeline(true);
      await pipeline.importAzureTraffic("c1", file, { ...opts("t1"), minSeverity: "Medium" });
      expect(await superRows(superTimelineStore!)).toHaveLength(0);
    });
  });

  it("without a super-timeline store the over-cap groups are not written and not marked imported", async () => {
    const file = jsonl([egressRow([pub("198.51.100.7", 3 * GIB, 0)]), netRow({ DestIp: "10.20.3.1" })]);
    const { pipeline } = await makePipeline();
    const capped = await withCap("1", () => pipeline.importAzureTraffic("c1", file, opts("t1")));
    expect(lastNote(capped)).toContain("NOT written");
    const second = await pipeline.importAzureTraffic("c1", file, opts("t2"));
    expect(lastNote(second)).toContain("1 duplicate record(s) skipped");
    expect(second.forensicTimeline.some((e) => e.dstIp === "10.20.3.1")).toBe(true);
  });

  it("when the super-timeline cap evicts rows, the over-cap groups are left re-importable", async () => {
    const file = jsonl([
      egressRow([pub("198.51.100.7", 3 * GIB, 0)]),
      ...[1, 2, 3].map((n) => netRow({ DestIp: `10.20.3.${n}` })),
    ]);
    await withCap("1", async () => {
      const { pipeline } = await makePipeline(true, 2);
      const capped = await pipeline.importAzureTraffic("c1", file, opts("t1"));
      expect(lastNote(capped)).toMatch(/evicted/);
      const second = await pipeline.importAzureTraffic("c1", file, opts("t2"));
      expect(lastNote(second)).toContain("1 duplicate record(s) skipped");
    });
  });

  it("over-cap groups the kept rows' super-timeline copy could evict stay re-importable", async () => {
    // A cap of one: the over-cap row fits, but the kept row's dual-write at settle would evict it.
    const file = jsonl([egressRow([pub("198.51.100.7", 3 * GIB, 0)]), netRow({ DestIp: "10.20.3.1" })]);
    await withCap("1", async () => {
      const { pipeline } = await makePipeline(true, 1);
      const capped = await pipeline.importAzureTraffic("c1", file, opts("t1"));
      expect(lastNote(capped)).toContain("not marked imported");
      const second = await pipeline.importAzureTraffic("c1", file, opts("t2"));
      expect(lastNote(second)).toContain("1 duplicate record(s) skipped");
    });
  });

  it("a denial the case already holds still makes this export's later allow denied-then-allowed", async () => {
    const { pipeline } = await makePipeline();
    const denied = netRow({
      FlowStatus: "Denied",
      AclRule: "deny-smb",
      FlowStartTime: "2026-01-10T02:05:00Z",
    });
    const allowed = netRow({
      FlowStartTime: "2026-01-10T02:40:00Z",
      FlowIntervalStartTime: "2026-01-10T02:30:00Z",
    });
    await pipeline.importAzureTraffic("c1", jsonl([denied]), opts("t1"));
    const second = await pipeline.importAzureTraffic("c1", jsonl([denied, allowed]), opts("t2"));
    expect(lastNote(second)).toContain("1 duplicate record(s) skipped");
    const allow = second.forensicTimeline.find((e) => e.description.includes(", allowed"));
    expect(allow?.severity).toBe("Medium");
  });

  it("reads a stored file from disk through the windows-log disk family, as the route does", async () => {
    const { pipeline, root } = await makePipeline();
    const path = join(root, "nta.jsonl");
    await writeFile(path, FILE);
    const state = await pipeline.importWindowsLogFile("c1", "azuretraffic", path, opts("t1"));
    expect(state.forensicTimeline.find((e) => e.dstIp === "198.51.100.7")?.severity).toBe("High");
    expect(lastNote(state)).toContain("Azure traffic analytics import:");
  });

  it("an import of only reference rows says so and adds no event", async () => {
    const { pipeline } = await makePipeline();
    const state = await pipeline.importAzureTraffic("c1", jsonl([topologyRow(), ipRow()]), opts("t1"));
    expect(state.forensicTimeline).toHaveLength(0);
    expect(JSON.stringify(state.timeline)).toContain("NTATopologyDetails row(s) skipped");
  });
});
