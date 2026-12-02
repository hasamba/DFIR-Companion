import { describe, it, expect } from "vitest";
import { parseNetworkLogs } from "../../src/analysis/networkImport.js";
import { parseAwsFlowLog } from "../../src/analysis/awsFlowLogImport.js";
import { parseAzureFlowLog } from "../../src/analysis/azureFlowLogImport.js";
import { parseGcpFlowLog } from "../../src/analysis/gcpFlowLogImport.js";
import { parseSentinelLinux } from "../../src/analysis/sentinelLinuxImport.js";
import { parseKapeCsv } from "../../src/analysis/kapeImport.js";
import { finalRunSummaries, type TransferRecord } from "../../src/analysis/rcloneImport.js";
import { aggregateEvents } from "../../src/analysis/eventAggregate.js";
import { stripAiExtractedFrom, deltaSchema } from "../../src/analysis/responseSchema.js";

// #3235: every byte-bearing importer records its counters as structured numbers, not just prose.
// Synthetic: 10.x internal, 198.51.100.x / 203.0.113.x external, made-up hosts.

describe("Zeek conn", () => {
  const conn = {
    uid: "C1",
    "id.orig_h": "10.0.5.20",
    "id.resp_h": "198.51.100.7",
    "id.resp_p": 443,
    proto: "tcp",
  };

  it("carries the exact summed counters and the last observation, not the rounded text", () => {
    const rows = [
      { ...conn, ts: 1767261600, orig_bytes: 1_500_001, resp_bytes: 900 },
      { ...conn, uid: "C2", ts: 1767261900, orig_bytes: 2_000_000, resp_bytes: 100 },
    ];
    const r = parseNetworkLogs(rows.map((o) => JSON.stringify(o)).join("\n"), { filename: "conn.json" });
    expect(r.events).toHaveLength(1);
    expect(r.events[0].transfer).toMatchObject({ kind: "flow", sent: 3_500_001, received: 1000 });
    expect(r.events[0].transfer?.last).toBeTruthy();
  });

  it("leaves a counter Zeek did not record ('-') absent rather than 0", () => {
    const r = parseNetworkLogs(
      JSON.stringify({ ...conn, ts: 1767261600, orig_bytes: "-", resp_bytes: "-" }),
      {
        filename: "conn.json",
      },
    );
    expect(r.events[0].transfer).toBeUndefined();
  });
});

describe("cloud flow logs", () => {
  it("AWS: an ACCEPT carries its bytes, a REJECT carries none", () => {
    const accept =
      "2 123456789010 eni-1 10.0.5.20 198.51.100.7 50000 443 6 20 4249 1418530010 1418530070 ACCEPT OK";
    const reject =
      "2 123456789010 eni-1 10.0.5.20 198.51.100.8 50001 443 6 20 999 1418530010 1418530070 REJECT OK";
    const r = parseAwsFlowLog([accept, reject].join("\n"));
    const byDst = new Map(r.events.map((e) => [e.dstIp, e]));
    expect(byDst.get("198.51.100.7")?.transfer).toEqual({ kind: "flow", sent: 4249 });
    expect(byDst.get("198.51.100.8")?.transfer).toBeUndefined();
  });

  it("Azure: a measured tuple carries both directions, a denied one none", () => {
    const blob = JSON.stringify({
      records: [
        {
          time: "2022-09-14T09:00:52.5625085Z",
          flowLogVersion: 4,
          macAddress: "112233445566",
          category: "FlowLogFlowEvent",
          targetResourceID:
            "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v",
          operationName: "FlowLogFlowEvent",
          flowRecords: {
            flows: [
              {
                aclID: "a",
                flowGroups: [
                  {
                    rule: "r",
                    flowTuples: [
                      "1663146003606,10.0.0.6,198.51.100.7,23956,443,6,O,E,NX,3,767,2,1580",
                      "1663145998065,203.0.113.4,10.0.0.6,55188,22,6,I,D,NX,0,0,0,0",
                    ],
                  },
                ],
              },
            ],
          },
        },
      ],
    });
    const r = parseAzureFlowLog(blob);
    const measured = r.events.find((e) => e.dstIp === "198.51.100.7");
    expect(measured?.transfer).toEqual({ kind: "flow", measurement: true, sent: 767, received: 1580 });
    expect(r.events.find((e) => e.srcIp === "203.0.113.4")?.transfer).toBeUndefined();
  });

  it("GCP: an observed record is marked an estimate; a dropped one carries none", () => {
    const entry = (payload: Record<string, unknown>) => ({
      insertId: `i${JSON.stringify(payload).length}`,
      logName: "projects/p/logs/compute.googleapis.com%2Fvpc_flows",
      resource: { type: "gce_subnetwork", labels: { project_id: "p" } },
      timestamp: "2024-05-01T10:00:05.000Z",
      jsonPayload: {
        connection: {
          src_ip: "10.128.0.2",
          dest_ip: "198.51.100.7",
          src_port: 51234,
          dest_port: 443,
          protocol: 6,
        },
        reporter: "SRC",
        bytes_sent: "8420",
        packets_sent: "12",
        start_time: "2024-05-01T09:59:58Z",
        end_time: "2024-05-01T10:00:03Z",
        ...payload,
      },
    });
    const observed = parseGcpFlowLog(JSON.stringify([entry({})]));
    expect(observed.events[0].transfer).toEqual({
      kind: "flow",
      estimate: true,
      measurement: true,
      sent: 8420,
    });
    const dropped = parseGcpFlowLog(
      JSON.stringify([
        entry({ disposition: "DROPPED", drop_reason: "x", bytes_dropped: "10", packets_dropped: "1" }),
      ]),
    );
    expect(dropped.events[0].transfer).toBeUndefined();
  });
});

describe("VMConnection", () => {
  const row = {
    TimeGenerated: "2022-05-11T18:09:38.868Z",
    Computer: "lnx-app-02",
    ProcessName: "curl",
    SourceIp: "10.0.0.4",
    DestinationIp: "198.51.100.7",
    DestinationPort: 443,
    Protocol: "tcp",
    RemoteIp: "198.51.100.7",
    BytesSent: 5000,
    BytesReceived: 200,
    Type: "VMConnection",
  };

  it("an outbound row counts what the VM sent as source → destination, kept on the host", () => {
    const r = parseSentinelLinux(JSON.stringify([{ ...row, Direction: "outbound" }]));
    expect(r.events[0].transfer).toEqual({
      kind: "flow",
      measurement: true,
      onHost: true,
      sent: 5000,
      received: 200,
    });
  });

  it("an inbound row's source → destination bytes are what the VM received", () => {
    const r = parseSentinelLinux(
      JSON.stringify([
        {
          ...row,
          Direction: "inbound",
          SourceIp: "203.0.113.4",
          DestinationIp: "10.0.0.4",
          RemoteIp: "203.0.113.4",
        },
      ]),
    );
    expect(r.events[0].transfer).toEqual({
      kind: "flow",
      measurement: true,
      onHost: true,
      sent: 200,
      received: 5000,
    });
  });
});

describe("SRUM", () => {
  const csv = [
    "Id,Timestamp,AppId,ExeInfo,UserName,Sid,InterfaceLuid,BytesSent,BytesReceived",
    "1,2026-01-01 10:00:00,104,C:\\Tools\\sync.exe,LAB\\user1,S-1-5-21-1-2-3-1001,168939,4000,10",
    "2,2026-01-01 11:00:00,104,C:\\Tools\\sync.exe,LAB\\user1,S-1-5-21-1-2-3-1001,168939,6000,10",
    "2,2026-01-01 11:00:00,104,C:\\Tools\\sync.exe,LAB\\user1,S-1-5-21-1-2-3-1001,168939,6000,10",
  ].join("\n");

  it("puts every distinct hourly sample on the per-row event, with no user name in the counter", () => {
    const r = parseKapeCsv(csv);
    const perRow = r.events.find((e) => /^SRUM network:/.test(e.description));
    expect(perRow?.transfer?.kind).toBe("app");
    expect(perRow?.transfer?.sent).toBe(10_000);
    expect(perRow?.transfer?.intervals).toHaveLength(2);
    expect(JSON.stringify(perRow?.transfer)).not.toMatch(/user1|S-1-5-21/);
  });

  it("never stamps the SRUM total event, so the same bytes are not read twice", () => {
    const big = csv.replace(/,4000,10/, ",4294967296,10");
    const total = parseKapeCsv(big).events.find((e) => /^SRUM total:/.test(e.description));
    expect(total).toBeDefined();
    expect(total?.transfer).toBeUndefined();
  });
});

describe("rclone run summaries", () => {
  const rec = (bytes: number | null, outcome: TransferRecord["outcome"] = "summary"): TransferRecord => ({
    time: "2026-01-01T10:00:00Z",
    file: "",
    outcome,
    destination: "",
    bytes,
    raw: "",
  });

  it("counts only the last cumulative total of each run", () => {
    const records = [rec(1024), rec(null, "copied"), rec(2048), rec(2048), rec(10), rec(500)];
    expect([...finalRunSummaries(records)].sort()).toEqual([3, 5]);
  });
});

describe("through aggregation and the import schema", () => {
  it("adds the counters of rows the aggregator collapses", () => {
    const base = {
      timestamp: "2026-01-01T10:00:00Z",
      description: "x",
      severity: "Low" as const,
      mitre: [],
      aggKey: "k",
    };
    const { events } = aggregateEvents([
      { ...base, transfer: { kind: "flow", sent: 10 } },
      { ...base, transfer: { kind: "flow", sent: 15, received: 1 } },
    ]);
    expect(events[0].transfer).toEqual({ kind: "flow", sent: 25, received: 1 });
  });

  it("survives the import delta schema but is stripped from a model's delta", () => {
    const delta = deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: [
        {
          id: "e1",
          timestamp: "2026-01-01T10:00:00Z",
          description: "x",
          severity: "Info",
          mitreTechniques: [],
          relatedFindingIds: [],
          sourceScreenshots: [],
          transfer: { kind: "flow", sent: 9 },
        },
      ],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    });
    expect(delta.forensicEvents?.[0]?.transfer).toEqual({ kind: "flow", sent: 9 });
    expect(stripAiExtractedFrom(delta).forensicEvents?.[0]?.transfer).toBeUndefined();
  });
});

describe("review regressions (#3235)", () => {
  it("a repeated Azure measurement is one reading, not two", () => {
    const base = {
      timestamp: "2026-01-01T10:00:00Z",
      description: "x",
      severity: "Low" as const,
      mitre: [],
      aggKey: "k",
    };
    const t = { kind: "flow" as const, sent: 767, received: 1580, measurement: true as const };
    const { events } = aggregateEvents([
      { ...base, transfer: t },
      { ...base, transfer: t },
    ]);
    expect(events[0].transfer).toMatchObject({ sent: 767, received: 1580 });
  });

  it("a Zeek connection read twice (same uid) is counted once", () => {
    const row = JSON.stringify({
      ts: 1767261600,
      uid: "Cdup",
      "id.orig_h": "10.0.5.20",
      "id.resp_h": "198.51.100.7",
      "id.resp_p": 443,
      proto: "tcp",
      orig_bytes: 100,
      resp_bytes: 1,
    });
    const r = parseNetworkLogs(`${row}\n${row}`, { filename: "conn.json" });
    expect(r.events[0].transfer?.sent).toBe(100);
  });

  it("a model cannot assert exporter-flow byte counters through the envelope", () => {
    const delta = {
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: [
        {
          id: "m1",
          timestamp: "2026-01-01T10:00:00Z",
          description: "x",
          severity: "Low",
          mitreTechniques: [],
          relatedFindingIds: [],
          sourceScreenshots: [],
          canonical: { exporterFlow: { inBytes: 4000 }, network: { protocol: "tcp" } },
        },
      ],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    } as unknown as Parameters<typeof stripAiExtractedFrom>[0];
    const stripped = stripAiExtractedFrom(delta).forensicEvents?.[0] as {
      canonical?: { exporterFlow?: unknown; network?: unknown };
    };
    expect(stripped?.canonical?.exporterFlow).toBeUndefined();
    expect(stripped?.canonical?.network).toEqual({ protocol: "tcp" });
  });
});
