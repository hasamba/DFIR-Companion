import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseAzureTraffic, parseAzureTrafficFile } from "../../src/analysis/azureTrafficFile.js";
import { flowPairs, parsePublicIps, trafficTable } from "../../src/analysis/azureTrafficRows.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import { egressRow, ipRow, jsonl, netRow, pub, topologyRow } from "../helpers/azureTrafficFixtures.js";

// #3693: Azure traffic analytics (NTANetAnalytics / NTAIpDetails / NTATopologyDetails).

const GIB = 1024 ** 3;
const MIB = 1024 ** 2;

const flows = (r: Awaited<ReturnType<typeof parseAzureTraffic>>) =>
  r.events.filter(
    (e) => e.canonical?.event.type === "flow" || e.description.startsWith("Azure traffic analytics flow"),
  );

describe("row shapes", () => {
  it("classifies each table by Type, and by field signature when Type is absent", () => {
    expect(trafficTable(netRow())).toBe("net");
    expect(trafficTable(ipRow())).toBe("ip");
    expect(trafficTable(topologyRow())).toBe("topology");
    const { Type: _a, ...net } = netRow();
    const { Type: _b, ...ip } = ipRow();
    const { Type: _c, ...topo } = topologyRow();
    expect([trafficTable(net), trafficTable(ip), trafficTable(topo)]).toEqual(["net", "ip", "topology"]);
    expect(trafficTable({ EventID: 4624, Computer: "x" })).toBeNull();
  });

  it("expands a public-IP list into one pair per entry with that entry's own counters", () => {
    const pairs = flowPairs(egressRow([pub("198.51.100.7", 300, 40), pub("203.0.113.9", 5, 6)]));
    expect(pairs).toEqual([
      { src: "10.20.1.5", dst: "198.51.100.7", bytesSrcToDest: 300, bytesDestToSrc: 40 },
      { src: "10.20.1.5", dst: "203.0.113.9", bytesSrcToDest: 5, bytesDestToSrc: 6 },
    ]);
  });

  it("reads a public source list (inbound to a workload) with the source as the public side", () => {
    const row = netRow({ SrcIp: "", SrcPublicIps: pub("192.0.2.44", 70, 9000), FlowDirection: "Inbound" });
    expect(flowPairs(row)).toEqual([
      { src: "192.0.2.44", dst: "10.20.2.7", bytesSrcToDest: 70, bytesDestToSrc: 9000 },
    ]);
  });

  it("refuses a malformed list entry and a row with lists on both sides (never a Cartesian guess)", () => {
    expect(parsePublicIps("198.51.100.7|1|1|1")).toBeNull();
    expect(parsePublicIps("198.51.100.7|1|1|1|1|-5|0")).toBeNull();
    expect(
      flowPairs(
        netRow({
          SrcIp: "",
          DestIp: "",
          SrcPublicIps: pub("192.0.2.1", 1, 1),
          DestPublicIps: pub("192.0.2.2", 1, 1),
        }),
      ),
    ).toBeNull();
  });

  it("keeps an absent counter absent, never 0", () => {
    const [pair] = flowPairs(netRow({ BytesSrcToDest: null, BytesDestToSrc: "" })) ?? [];
    expect(pair).toEqual({ src: "10.20.1.5", dst: "10.20.2.7" });
  });
});

describe("detection", () => {
  it("claims every table, and an export without its Type column", () => {
    for (const row of [netRow(), ipRow(), topologyRow()])
      expect(detectImportKind("export.jsonl", jsonl([row, row]))).toBe("azuretraffic");
    const { Type: _t, ...bare } = netRow();
    expect(detectImportKind("export.jsonl", jsonl([bare]))).toBe("azuretraffic");
  });

  it("leaves a generic SIEM row alone", () => {
    const siem = { "@timestamp": "2026-01-10T02:00:00Z", event: { code: 4624 }, host: { name: "h" } };
    expect(detectImportKind("export.jsonl", jsonl([siem, siem]))).not.toBe("azuretraffic");
  });
});

describe("aggregation", () => {
  it("folds repeated intervals of one flow into one counted event whose bytes add", async () => {
    const rows = [0, 10, 20].map((m) =>
      netRow({
        FlowIntervalStartTime: `2026-01-10T03:${String(m).padStart(2, "0")}:00Z`,
        FlowStartTime: `2026-01-10T03:${String(m).padStart(2, "0")}:05Z`,
      }),
    );
    const r = await parseAzureTraffic(jsonl(rows));
    expect(r.events).toHaveLength(1);
    const [e] = r.events;
    expect(e.count).toBe(3);
    expect(e.transfer).toMatchObject({ kind: "flow", sent: 3000, received: 1500 });
    expect(e.severity).toBe("Info");
    expect(e.asset).toBe("vm-web1");
    expect(e.canonical?.cloud?.accountId).toBe("00000000-1111-2222-3333-444444444444");
    expect(e.description).toContain(
      "10.20.1.5 (VM rg-lab/vm-web1) -> 10.20.2.7 (VM rg-lab/vm-file1) port 445 (tcp)",
    );
    expect(e.description).toContain("3 observation(s)");
  });

  it("keeps two UTC days, and two capturing NICs of one flow, apart", async () => {
    const r = await parseAzureTraffic(
      jsonl([
        netRow(),
        netRow({ FlowIntervalStartTime: "2026-01-11T02:00:00Z", FlowStartTime: "2026-01-11T02:10:00Z" }),
        netRow({ MacAddress: "00-11-22-33-44-66", FlowDirection: "Inbound" }),
      ]),
    );
    expect(r.events).toHaveLength(3);
    expect(r.events.every((e) => (e.count ?? 1) === 1)).toBe(true);
  });

  it("skips status rows, topology rows and link-local chatter, and names each count", async () => {
    const r = await parseAzureTraffic(
      jsonl([
        netRow({ SubType: "StatusMessage", SrcIp: "", DestIp: "" }),
        topologyRow(),
        netRow({ SrcIp: "fe80::1", DestIp: "ff02::1:3", FlowType: "Unknown" }),
        netRow(),
      ]),
    );
    expect(r).toMatchObject({ statusRows: 1, topologyRows: 1, unroutableRows: 1, flowRows: 2, malformed: 0 });
    expect(r.events).toHaveLength(1);
  });
});

describe("grading", () => {
  it("an external peer receiving >= 1 GiB in a day is High; >= 100 MiB is Medium; less is Info", async () => {
    const r = await parseAzureTraffic(
      jsonl([
        egressRow([pub("198.51.100.7", 2 * GIB, 10)]),
        egressRow([pub("198.51.100.8", 200 * MIB, 10)]),
        egressRow([pub("198.51.100.9", 90 * MIB, 10)]),
      ]),
    );
    const sev = Object.fromEntries(r.events.map((e) => [e.dstIp, e.severity]));
    expect(sev).toEqual({ "198.51.100.7": "High", "198.51.100.8": "Medium", "198.51.100.9": "Info" });
    const high = r.events.find((e) => e.dstIp === "198.51.100.7");
    expect(high?.description).toContain(
      "Graded: 2.0 GiB left the workload to an external address in one day",
    );
    // Volume alone never makes an IOC.
    expect(r.iocs).toHaveLength(0);
  });

  it("sums the day's intervals before grading", async () => {
    const half = (m: number) =>
      egressRow([pub("198.51.100.7", 600 * MIB, 0)], {
        FlowIntervalStartTime: `2026-01-10T0${m}:00:00Z`,
        FlowStartTime: `2026-01-10T0${m}:05:00Z`,
      });
    const r = await parseAzureTraffic(jsonl([half(1), half(2)]));
    expect(r.events[0]).toMatchObject({ severity: "High", count: 2 });
  });

  it("counts bytes leaving the workload when the public peer is the source", async () => {
    const r = await parseAzureTraffic(
      jsonl([
        netRow({ SrcIp: "", SrcPublicIps: pub("192.0.2.44", 10, 3 * GIB), FlowType: "ExternalPublic" }),
      ]),
    );
    expect(r.events[0].severity).toBe("High");
    expect(r.events[0].asset).toBe("vm-file1");
  });

  it("an Azure-owned peer needs >= 1 GiB and then grades Medium", async () => {
    const r = await parseAzureTraffic(
      jsonl([
        egressRow([pub("198.51.100.7", 2 * GIB, 0)], { FlowType: "AzurePublic" }),
        egressRow([pub("198.51.100.8", 500 * MIB, 0)], { FlowType: "AzurePublic" }),
      ]),
    );
    const sev = Object.fromEntries(r.events.map((e) => [e.dstIp, e.severity]));
    expect(sev).toEqual({ "198.51.100.7": "Medium", "198.51.100.8": "Info" });
  });

  it("MaliciousFlow: allowed is High, denied is Low, and the public peer becomes an IOC", async () => {
    const r = await parseAzureTraffic(
      jsonl([
        netRow({
          FlowType: "MaliciousFlow",
          SrcIp: "203.0.113.50",
          DestPort: 22,
          FlowStatus: "Denied",
          FlowDirection: "Inbound",
        }),
        netRow({ FlowType: "MaliciousFlow", SrcIp: "203.0.113.51", DestPort: 22, FlowDirection: "Inbound" }),
      ]),
    );
    const sev = Object.fromEntries(r.events.map((e) => [e.srcIp, e.severity]));
    expect(sev).toEqual({ "203.0.113.50": "Low", "203.0.113.51": "High" });
    expect(r.iocs.map((i) => i.value).sort()).toEqual(["203.0.113.50", "203.0.113.51"]);
  });

  it("an NTAIpDetails threat row in the same file grades flows to that IP, wherever it sits in the file", async () => {
    const flow = egressRow([pub("198.51.100.66", 4000, 900)]);
    const threat = ipRow({
      Ip: "198.51.100.66",
      ThreatType: "C2",
      ThreatDescription: "Command & Control node",
    });
    for (const rows of [
      [flow, threat],
      [threat, flow],
    ]) {
      const r = await parseAzureTraffic(jsonl(rows));
      const f = flows(r).find((e) => e.dstIp === "198.51.100.66");
      expect(f?.severity).toBe("High");
      expect(f?.description).toContain("C2 (traffic analytics threat intelligence)");
    }
  });

  it("denied then allowed at the same NIC the same day is Medium; the other NIC's deny is not a match", async () => {
    const denied = netRow({
      FlowStatus: "Denied",
      AclRule: "deny-smb",
      FlowStartTime: "2026-01-10T02:05:00Z",
    });
    const allowed = netRow({
      FlowStartTime: "2026-01-10T02:40:00Z",
      FlowIntervalStartTime: "2026-01-10T02:30:00Z",
    });
    const r = await parseAzureTraffic(jsonl([allowed, denied]));
    const allow = r.events.find((e) => e.description.includes(", allowed"));
    expect(allow?.severity).toBe("Medium");
    expect(allow?.description).toContain("allowed after the same flow was denied earlier that day");

    const otherNic = netRow({
      FlowStatus: "Denied",
      MacAddress: "00-11-22-33-44-66",
      FlowDirection: "Inbound",
    });
    const r2 = await parseAzureTraffic(jsonl([allowed, otherNic]));
    expect(r2.events.find((e) => e.description.includes(", allowed"))?.severity).toBe("Info");
  });

  it("a deny after the last allow is not denied-then-allowed", async () => {
    const allowed = netRow({ FlowStartTime: "2026-01-10T02:05:00Z" });
    const denied = netRow({
      FlowStatus: "Denied",
      FlowStartTime: "2026-01-10T05:00:00Z",
      FlowIntervalStartTime: "2026-01-10T05:00:00Z",
    });
    const r = await parseAzureTraffic(jsonl([allowed, denied]));
    expect(r.events.find((e) => e.description.includes(", allowed"))?.severity).toBe("Info");
  });
});

describe("NTAIpDetails", () => {
  it("a threat row is an IOC with its verdict and one event per IP; plain rows are reference data", async () => {
    const r = await parseAzureTraffic(
      jsonl([
        ipRow(),
        ipRow({ Ip: "203.0.113.70", ThreatType: "Botnet", ThreatDescription: "honeypot brute force" }),
        ipRow({
          Ip: "203.0.113.70",
          ThreatType: "Botnet",
          ThreatDescription: "honeypot brute force",
          FlowIntervalStartTime: "2026-01-10T03:00:00Z",
        }),
        ipRow({ Ip: "203.0.113.71", ThreatType: "C2", DnsDomain: "c2.example.test" }),
      ]),
    );
    expect(r).toMatchObject({ ipRows: 4, threatRows: 3 });
    const sev = Object.fromEntries(r.events.map((e) => [e.dstIp, [e.severity, e.count ?? 1]]));
    expect(sev).toEqual({ "203.0.113.70": ["Low", 2], "203.0.113.71": ["Medium", 1] });
    expect(r.iocs.map((i) => `${i.type}:${i.value}`).sort()).toEqual([
      "domain:c2.example.test",
      "ip:203.0.113.70",
      "ip:203.0.113.71",
    ]);
  });
});

describe("the event cap", () => {
  it("keeps graded groups first and counts what it dropped by severity", async () => {
    const rows = [
      egressRow([pub("198.51.100.7", 2 * GIB, 0)]),
      ...[1, 2, 3, 4].map((n) => netRow({ DestIp: `10.20.3.${n}` })),
    ];
    const r = await parseAzureTraffic(jsonl(rows), { maxEvents: 2 });
    expect(r.events).toHaveLength(2);
    expect(r.events[0].severity).toBe("High");
    expect(r.overCap).toEqual({ Info: 3 });
    expect(r.groups).toBe(5);
  });

  it("hands back the over-cap groups, graded and described, instead of discarding them (#3725)", async () => {
    const rows = [
      egressRow([pub("198.51.100.7", 2 * GIB, 0)]),
      ...[1, 2, 3, 4].map((n) => netRow({ DestIp: `10.20.3.${n}` })),
    ];
    const r = await parseAzureTraffic(jsonl(rows), { maxEvents: 2 });
    expect(r.overflow).toHaveLength(3);
    expect(r.overflow.every((e) => e.severity === "Info")).toBe(true);
    expect(r.overflow.every((e) => e.description.length > 0)).toBe(true);
    const all = [...r.events, ...r.overflow].map((e) => e.dstIp).sort();
    expect(new Set(all).size).toBe(5);
  });
});

describe("reading from disk", () => {
  it("counts a damaged line between good ones as malformed, on both paths", async () => {
    const text = `${JSON.stringify(netRow())}\n{"SrcIp": "10.20.1.5", "Dest\n${JSON.stringify(netRow())}\n`;
    const path = join(await mkdtemp(join(tmpdir(), "dfir-nta-")), "nta.jsonl");
    await writeFile(path, text);
    for (const r of [await parseAzureTraffic(text), await parseAzureTrafficFile(path)]) {
      expect(r.malformed).toBe(1);
      expect(r.flowRows).toBe(2);
    }
  });

  it("imports exactly what the whole-text path imports", async () => {
    const text = jsonl([
      netRow(),
      egressRow([pub("198.51.100.7", 2 * GIB, 0), pub("198.51.100.8", 5, 5)]),
      ipRow({ Ip: "198.51.100.8", ThreatType: "Malware" }),
      topologyRow(),
    ]);
    const path = join(await mkdtemp(join(tmpdir(), "dfir-nta-")), "nta.jsonl");
    await writeFile(path, text);
    const strip = (r: Awaited<ReturnType<typeof parseAzureTraffic>>) => JSON.stringify(r);
    expect(strip(await parseAzureTrafficFile(path, {}, { chunkBytes: 64 }))).toBe(
      strip(await parseAzureTraffic(text)),
    );
  });
});
