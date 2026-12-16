import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { egressRow, ipRow, jsonl, netRow, pub, topologyRow } from "../helpers/azureTrafficFixtures.js";

// #3693 end to end: the Azure traffic analytics import through the real pipeline, with a record ledger.

async function makePipeline() {
  const root = await mkdtemp(join(tmpdir(), "dfir-nta-ingest-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { pipeline, root };
}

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
