import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { parseAzureTraffic } from "../../src/analysis/azureTrafficFile.js";
import { cloudOperationKey } from "../../src/analysis/synthSelectOperation.js";
import { isTrafficFlow } from "../../src/analysis/azureThreatMerge.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { LineRecordLedger } from "../../src/analysis/lineRecordGate.js";
import { SUB, egressRow, ipRow, jsonl, pub } from "../helpers/azureTrafficFixtures.js";

// #3829: bulk HTTPS from most of the fleet to ONE external address over the same window is infrastructure
// (log shipping, backup, evidence collection), not twelve exfiltrations. Synthetic VMs, RFC 5737 addresses.

const GIB = 1024 ** 3;
const MIB = 1024 ** 2;
const SINK = "198.51.100.7";

type Parsed = Awaited<ReturnType<typeof parseAzureTraffic>>;

/** One VM's day of egress to `peer`, split over two intervals (8 hours apart) so the bytes add. */
function vmEgress(i: number, bytes: number, peer = SINK) {
  return [1, 8].map((h) =>
    egressRow([pub(peer, bytes / 2, 1000)], {
      SrcIp: `10.20.1.${i}`,
      SrcVm: `rg-lab/vm-app${i}`,
      MacAddress: `00-11-22-33-44-${String(i).padStart(2, "0")}`,
      FlowIntervalStartTime: `2026-01-10T0${h}:00:00Z`,
      FlowStartTime: `2026-01-10T0${h}:05:00Z`,
    }),
  );
}

const flowsTo = (r: Parsed, peer: string) => r.events.filter((e) => isTrafficFlow(e) && e.dstIp === peer);
const summaries = (r: Parsed) => r.events.filter((e) => e.canonical?.event.type === "flow-fleet-summary");

describe("fleet-wide bulk egress to one address (#3829)", () => {
  it("12 VMs each sending 5-10 GiB to one address: no per-host High, every flow Low, one Medium summary", async () => {
    const rows = Array.from({ length: 12 }, (_, k) => vmEgress(k + 1, (5 + (k % 6)) * GIB)).flat();
    const r = await parseAzureTraffic(jsonl(rows));
    const flows = flowsTo(r, SINK);
    expect(flows).toHaveLength(12);
    expect(flows.every((e) => e.severity === "Low")).toBe(true);
    expect(flows[0].description).toContain("12 of 12 hosts");
    expect(flows[0].description).toContain("fleet pattern");
    const [summary, ...rest] = summaries(r);
    expect(rest).toHaveLength(0);
    expect(summary.severity).toBe("Medium");
    expect(summary.description).toContain(`12 hosts sent`);
    expect(summary.description).toContain(SINK);
    expect(summary.timestamp).toBe("2026-01-10T01:05:00.000Z");
    // Never a second byte count beside the per-host rows, never a flow or a cloud operation.
    expect(summary.transfer).toBeUndefined();
    expect(isTrafficFlow(summary)).toBe(false);
    expect(cloudOperationKey(summary as unknown as ForensicEvent)).toBeNull();
    // The summary is not a flow group: the group and dropped arithmetic is unchanged.
    expect(r.groups).toBe(12);
    expect(r.dropped).toBe(0);
  });

  it("one VM sending 8 GiB to an address no other VM uses stays High beside the fleet", async () => {
    const fleet = Array.from({ length: 12 }, (_, k) => vmEgress(k + 1, 6 * GIB)).flat();
    const lone = vmEgress(40, 8 * GIB, "203.0.113.9");
    const r = await parseAzureTraffic(jsonl([...fleet, ...lone]));
    const [one] = flowsTo(r, "203.0.113.9");
    expect(one.severity).toBe("High");
    expect(one.description).not.toContain("fleet pattern");
    expect(summaries(r)).toHaveLength(1);
  });

  it("the reported 6-87 GiB spread is still one fleet: zero High", async () => {
    const gib = [6, 8, 10, 12, 15, 20, 25, 30, 40, 55, 70, 87];
    const r = await parseAzureTraffic(jsonl(gib.flatMap((g, k) => vmEgress(k + 1, g * GIB))));
    expect(r.events.filter((e) => e.severity === "High")).toHaveLength(0);
  });

  it("a host sending 10x the other hosts' median to the fleet's address stands out and stays High", async () => {
    const fleet = Array.from({ length: 11 }, (_, k) => vmEgress(k + 1, 2 * GIB)).flat();
    const r = await parseAzureTraffic(jsonl([...fleet, ...vmEgress(30, 40 * GIB)]));
    const flows = flowsTo(r, SINK);
    const high = flows.filter((e) => e.severity === "High");
    expect(high.map((e) => e.srcIp)).toEqual(["10.20.1.30"]);
    expect(high[0].description).toContain("20.0x the median");
    expect(flows.filter((e) => e.severity === "Low")).toHaveLength(11);
    expect(summaries(r)[0].description).toContain("vm-app30");
  });

  it("two or three hosts to one address are not a fleet: High as before", async () => {
    const r = await parseAzureTraffic(jsonl([1, 2, 3].flatMap((i) => vmEgress(i, 4 * GIB))));
    expect(flowsTo(r, SINK).every((e) => e.severity === "High")).toBe(true);
    expect(summaries(r)).toHaveLength(0);
  });

  it("a handful of hosts that are not most of the fleet stay High", async () => {
    const few = [1, 2, 3, 4, 5].flatMap((i) => vmEgress(i, 4 * GIB));
    // 15 more hosts with ordinary small egress elsewhere that day: 5 of 20 is not most of the fleet.
    const quiet = Array.from({ length: 15 }, (_, k) => vmEgress(k + 50, 2 * MIB, "192.0.2.80")).flat();
    const r = await parseAzureTraffic(jsonl([...few, ...quiet]));
    expect(flowsTo(r, SINK).every((e) => e.severity === "High")).toBe(true);
    expect(summaries(r)).toHaveLength(0);
  });

  it("a threat verdict on the fleet's address still grades every allowed flow High", async () => {
    const rows = Array.from({ length: 8 }, (_, k) => vmEgress(k + 1, 3 * GIB)).flat();
    const threat = ipRow({ Ip: SINK, ThreatType: "C2", ThreatDescription: "synthetic test verdict" });
    const r = await parseAzureTraffic(jsonl([...rows, threat]));
    const flows = flowsTo(r, SINK);
    expect(flows.every((e) => e.severity === "High")).toBe(true);
    // Never told it is infrastructure, and no summary that says so.
    expect(flows.some((e) => e.description.includes("fleet pattern"))).toBe(false);
    expect(summaries(r)).toHaveLength(0);
  });

  it("a standout host's smaller side flow keeps its own grade: never raised to High", async () => {
    const fleet = Array.from({ length: 11 }, (_, k) => vmEgress(k + 1, 2 * GIB)).flat();
    const side = egressRow([pub(SINK, 150 * MIB, 10)], {
      SrcIp: "10.20.1.30",
      SrcVm: "rg-lab/vm-app30",
      MacAddress: "00-11-22-33-44-30",
      DestPort: 8443,
    });
    const r = await parseAzureTraffic(jsonl([...fleet, ...vmEgress(30, 40 * GIB), side]));
    const host = flowsTo(r, SINK).filter((e) => e.srcIp === "10.20.1.30");
    expect(host.map((e) => [e.port, e.severity]).sort()).toEqual([
      [443, "High"],
      [8443, "Medium"],
    ]);
  });

  it("a fleet straddling UTC midnight grades no host High on either day", async () => {
    const at = (i: number, day: string, h: string, bytes: number) =>
      egressRow([pub(SINK, bytes, 10)], {
        SrcIp: `10.20.1.${i}`,
        SrcVm: `rg-lab/vm-app${i}`,
        MacAddress: `00-11-22-33-44-${String(i).padStart(2, "0")}`,
        FlowIntervalStartTime: `${day}T${h}:00:00Z`,
        FlowStartTime: `${day}T${h}:00:30Z`,
      });
    const rows = Array.from({ length: 10 }, (_, k) => [
      at(k + 1, "2026-01-10", "23", 300 * MIB),
      at(k + 1, "2026-01-11", "05", (6 + k) * GIB),
    ]).flat();
    const r = await parseAzureTraffic(jsonl(rows));
    expect(r.events.filter((e) => e.severity === "High")).toHaveLength(0);
    expect(summaries(r)).toHaveLength(2);
  });

  it("one flow seen at two capture points is one host's bytes, not twice", async () => {
    const fleet = Array.from({ length: 6 }, (_, k) => vmEgress(k + 1, 2 * GIB)).flat();
    const twice = ["x/rg-lab-net/vnet-lab", "x/rg-lab-net/nic-app9"].map((target) =>
      egressRow([pub(SINK, 20 * GIB, 10)], {
        SrcIp: "10.20.1.9",
        SrcVm: "rg-lab/vm-app9",
        TargetResourceId: target,
      }),
    );
    const r = await parseAzureTraffic(jsonl([...fleet, ...twice]));
    // 20 GiB is 10x the 2 GiB median, 40 GiB would be 20x: the summary total says which was counted.
    expect(summaries(r)[0].description).toContain("7 hosts sent 32.0 GiB in total");
  });

  it("the same private address in two subscriptions is two hosts", async () => {
    const other = "99999999-1111-2222-3333-444444444444";
    const rows = [1, 2].flatMap((i) =>
      [SUB, other].flatMap((sub) =>
        vmEgress(i, 3 * GIB).map((row) => ({
          ...row,
          SrcSubscription: sub,
          SrcVm: `rg-${sub.slice(0, 2)}/vm${i}`,
        })),
      ),
    );
    const r = await parseAzureTraffic(jsonl(rows));
    expect(summaries(r)[0]?.description).toContain("4 hosts sent");
  });

  it("a partly re-imported export still sees the whole fleet; a full re-import adds no summary", async () => {
    const rows = Array.from({ length: 12 }, (_, k) => vmEgress(k + 1, 6 * GIB)).flat();
    const ledger = (dupes: number): LineRecordLedger => {
      let n = 0;
      return {
        classify: async (ids) => ids.map(() => (n++ < dupes ? "duplicate" : "new")),
        provenance: { groupOf: (k) => k, onMember: () => {} },
      };
    };
    const half = await parseAzureTraffic(jsonl(rows), { recordLedger: ledger(12) });
    const flows = flowsTo(half, SINK);
    expect(flows).toHaveLength(6);
    expect(flows.every((e) => e.severity === "Low")).toBe(true);
    expect(summaries(half)).toHaveLength(1);
    const again = await parseAzureTraffic(jsonl(rows), { recordLedger: ledger(Infinity) });
    expect(again.events).toHaveLength(0);
  });

  it("end to end: Low per-host flows and ONE summary, which a wider later upload replaces", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-nta-fleet-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const pipeline = new AnalysisPipeline({
      stateStore: new StateStore(cases),
      cloudRecordStore: new CloudRecordStore(cases),
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const text = jsonl(Array.from({ length: 12 }, (_, k) => vmEgress(k + 1, 7 * GIB)).flat());
    const opts = (p: string) => ({ label: `${p}.jsonl`, idPrefix: p, importedAt: "2026-03-02T00:00:00Z" });
    const vms = (n: number) => Array.from({ length: n }, (_, k) => vmEgress(k + 1, 7 * GIB)).flat();
    // Half the fleet first, then the whole export (half of it already held), then the same export again.
    await pipeline.importAzureTraffic("c1", jsonl(vms(6)), opts("t1"));
    await pipeline.importAzureTraffic("c1", text, opts("t2"));
    const state = await pipeline.importAzureTraffic("c1", text, opts("t3"));
    const rows = state.forensicTimeline.filter((e) => e.dstIp === SINK);
    expect(rows.filter((e) => e.severity === "High")).toHaveLength(0);
    const sums = rows.filter((e) => e.canonical?.event.type === "flow-fleet-summary");
    expect(sums).toHaveLength(1);
    expect(sums[0].description).toContain("12 hosts sent");
    expect(rows.filter((e) => e.severity === "Low")).toHaveLength(12);
  });
});
