import { describe, expect, it } from "vitest";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { parseOktaSystemLog, parseOktaSystemLogGated } from "../../src/analysis/oktaImport.js";
import { parseGraphActivity, readGraphActivityRecords } from "../../src/analysis/graphActivityImport.js";
import { GRAPH_BULK_MIN } from "../../src/analysis/graphBulkRead.js";
import { parseCombinedLog, parseCombinedLogGated } from "../../src/analysis/combinedLogImport.js";
import { TRANSFER_FILES } from "../../src/analysis/webFileTransfers.js";
import { parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { readCloudRecords } from "../../src/analysis/cloudRecords.js";
import { parseAzureStorageLog, parseAzureStorageLogGated } from "../../src/analysis/azureStorageLogImport.js";
import { parseSentinelLinux } from "../../src/analysis/sentinelLinuxImport.js";
import { parseFortigateLog, parseFortigateLogProgress } from "../../src/analysis/fortigateImport.js";
import { parsePanosLog, parsePanosLogProgress } from "../../src/analysis/panosImport.js";
import { parseAwsFlowLog, parseAwsFlowLogGated } from "../../src/analysis/awsFlowLogImport.js";
import { parseAzureFlowLog, parseAzureFlowLogGated } from "../../src/analysis/azureFlowLogImport.js";
import { parseGcpFlowLog } from "../../src/analysis/gcpFlowLogImport.js";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { accessRow, jsonl as agwJsonl, wafRow } from "../helpers/appGatewayFixtures.js";
import { G, USER, jsonl as graphJsonl, mgal } from "../helpers/graphActivityFixtures.js";
import { sasBurstRows } from "../helpers/storageBlobLogFixtures.js";
import { awsFlowLine, azureFlowBlob, azureTuple } from "../helpers/flowLogFixtures.js";
import { fakeLedger, fortiFail, fortiSuccess, panosGp } from "../helpers/logLedgerFixtures.js";

// #2353 (a): whole-file M365 and Cloud Activity imports stamp the hash of the text they parsed on
// every canonical row, as whole-file CloudTrail and every streamed cloud import already do, so a
// Sigma re-grade can tell a stored file that changed since the import.

const ual = JSON.stringify([
  {
    Id: "u-1",
    CreationTime: "2026-03-01T10:00:00",
    Operation: "New-InboxRule",
    Workload: "Exchange",
    UserId: "alice@example.test",
    ClientIP: "198.51.100.7",
    OrganizationId: "t1",
    RecordType: 1,
  },
  {
    Id: "u-2",
    CreationTime: "2026-03-01T10:00:01",
    Operation: "MailItemsAccessed",
    Workload: "Exchange",
    UserId: "alice@example.test",
    ClientIP: "198.51.100.7",
    OrganizationId: "t1",
    RecordType: 50,
  },
]);

const gcp = JSON.stringify([
  {
    timestamp: "2026-03-01T10:00:01Z",
    insertId: "g-1",
    logName: "projects/p1/logs/cloudaudit.googleapis.com%2Factivity",
    resource: { type: "service_account", labels: { project_id: "p1" } },
    protoPayload: {
      "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
      methodName: "google.iam.admin.v1.DisableServiceAccount",
      serviceName: "iam.googleapis.com",
      resourceName: "projects/-/serviceAccounts/123456789012345678901",
      authenticationInfo: { principalEmail: "alice@example.com" },
      requestMetadata: { callerIp: "198.51.100.7" },
    },
  },
]);

const azure = JSON.stringify([
  {
    eventTimestamp: "2026-03-01T10:00:02Z",
    operationName: { value: "Microsoft.Compute/virtualMachines/runCommand/action" },
    caller: "alice@example.test",
    callerIpAddress: "198.51.100.7",
    resourceId: "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
    status: { value: "Succeeded" },
    eventDataId: "az-1",
  },
]);

const hashes = (events: Array<{ canonical?: { evidence: { sourceArtifactHash?: string } } }>) => {
  const canonical = events.filter((e) => e.canonical);
  expect(canonical.length).toBeGreaterThan(0);
  return new Set(canonical.map((e) => e.canonical!.evidence.sourceArtifactHash));
};

describe("whole-file source hash (#2353)", () => {
  it("M365: every canonical row carries the hash of the parsed text", () => {
    expect(hashes(parseM365Audit(ual).events)).toEqual(new Set([sourceArtifactHash(ual)]));
  });

  it("Cloud Activity (GCP and Azure): every canonical row carries the hash of the parsed text", () => {
    expect(hashes(parseCloudActivity(gcp).events)).toEqual(new Set([sourceArtifactHash(gcp)]));
    expect(hashes(parseCloudActivity(azure).events)).toEqual(new Set([sourceArtifactHash(azure)]));
  });

  it("a parse with no text (the streaming providers) stamps no hash of the empty string", () => {
    const { records } = { records: JSON.parse(gcp) as Record<string, unknown>[] };
    const events = parseCloudActivity("", { records }).events.filter((e) => e.canonical);
    expect(events.length).toBeGreaterThan(0);
    for (const e of events) expect(e.canonical!.evidence.sourceArtifactHash).toBeUndefined();
  });
});

// #4214: a Defender XDR advanced-hunting export. Its sign-in and summary rows have an envelope of
// this importer; its device rows have none yet, so there is nothing to put the hash on.
describe("whole-file source hash, Defender advanced hunting (#4214)", () => {
  const T0 = Date.parse("2026-03-01T10:00:00Z");
  const at = (seconds: number): string => new Date(T0 + seconds * 1000).toISOString();
  const jsonl = (rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");

  const signIn = (i: number, over: object = {}) => ({
    Timestamp: at(i * 60),
    Type: "AADSignInEventsBeta",
    ReportId: `rep-${i}`,
    RequestId: `req-${i}`,
    ResourceTenantId: "00000000-0000-4000-8000-0000000000aa",
    AccountUpn: `user${i}@example.test`,
    Application: "Example Portal",
    ErrorCode: 50126,
    IPAddress: "203.0.113.20",
    LogonType: '["interactiveUser"]',
    ...over,
  });
  const workloadSignIn = {
    Timestamp: at(0),
    Type: "AADSpnSignInEventsBeta",
    ReportId: "spn-1",
    TenantId: "00000000-0000-4000-8000-0000000000aa",
    ServicePrincipalId: "44444444-0000-4000-8000-000000000001",
    ServicePrincipalName: "build-agent",
    Application: "build-agent",
    ErrorCode: 7000215,
    IPAddress: "198.51.100.7",
    IsManagedIdentity: 0,
  };
  const connection = (i: number) => ({
    Timestamp: at(i * 6),
    DeviceName: "db01.example.test",
    ActionType: "ConnectionRequest",
    RemoteIP: "192.0.2.10",
    RemotePort: 100 + i,
    InitiatingProcessFileName: "nc",
    InitiatingProcessFolderPath: "/usr/bin/nc",
    InitiatingProcessAccountName: "svc",
    ReportId: i,
  });
  const command = (i: number) => ({
    Timestamp: at(i * 10),
    DeviceName: "srv01.example.test",
    ActionType: "ProcessCreated",
    FileName: "dash",
    FolderPath: "/usr/bin/dash",
    ProcessCommandLine: `sh -c -- '${["whoami", "hostname", "dir", "type", "net"][i % 5]} ${i}'`,
    InitiatingProcessFileName: "postgres",
    InitiatingProcessFolderPath: "/usr/lib/postgresql/16/bin/postgres",
    ReportId: 1000 + i,
  });
  const times = <T>(n: number, make: (i: number) => T): T[] => Array.from({ length: n }, (_, i) => make(i));

  it("JSON Lines: user and service-principal sign-ins carry the hash of the text", () => {
    const text = jsonl([signIn(0), workloadSignIn]);
    const { events } = parseMdeHunting(text);
    expect(events.filter((e) => e.canonical)).toHaveLength(2);
    expect(hashes(events)).toEqual(new Set([sourceArtifactHash(text)]));
  });

  it("the portal's CSV: a sign-in carries the hash of the text", () => {
    const { Type: _table, ...row } = signIn(0);
    const cells = Object.values(row).map((v) => `"${String(v).replaceAll('"', '""')}"`);
    const text = [Object.keys(row).join(","), cells.join(",")].join("\r\n");
    expect(hashes(parseMdeHunting(text).events)).toEqual(new Set([sourceArtifactHash(text)]));
  });

  it("the spray, port scan and command burst rows carry it too", () => {
    const text = jsonl([...times(6, signIn), ...times(20, connection), ...times(12, command)]);
    const { events } = parseMdeHunting(text);
    for (const lead of ["Password-spray pattern", "Port scan by", "Command burst:"]) {
      const row = events.find((e) => e.description.startsWith(lead));
      expect(row?.canonical, lead).toBeDefined();
      expect(row?.canonical?.evidence.sourceArtifactHash, lead).toBe(sourceArtifactHash(text));
    }
  });

  it("hashes the whole text, with the line break that ends it", () => {
    const text = `${jsonl([signIn(0)])}\n`;
    expect(sourceArtifactHash(text)).not.toBe(sourceArtifactHash(text.trim()));
    expect(hashes(parseMdeHunting(text).events)).toEqual(new Set([sourceArtifactHash(text)]));
  });

  it("device rows get no envelope for the hash's sake", () => {
    const { events } = parseMdeHunting(jsonl(times(3, connection)));
    expect(events).toHaveLength(3);
    expect(events.some((e) => e.canonical)).toBe(false);
  });
});

// #4228: the importers that had an envelope on their rows and no hash (or, for Sentinel Linux, the
// hash of text rebuilt from the export, which matches no file in the case).
describe("whole-file source hash, the other importers with an envelope (#4228)", () => {
  /** Every row that `named` picks exists with an envelope, and every envelope names the whole text. */
  const expectHashed = (events: readonly SiemEvent[], text: string, ...named: RegExp[]) => {
    expect(text.endsWith("\n")).toBe(true); // the hash covers the line break that ends the file
    for (const re of named)
      expect(
        events.some((e) => re.test(e.description) && e.canonical),
        String(re),
      ).toBe(true);
    expect(hashes([...events])).toEqual(new Set([sourceArtifactHash(text)]));
  };
  const lines = (...rows: string[]): string => rows.map((r) => `${r}\n`).join("");
  const recordLedger = () => ({ recordLedger: fakeLedger().ledger });

  it("Okta system log, parsed directly and through the record ledger", async () => {
    const text = lines(
      JSON.stringify({
        uuid: "okta-1",
        published: "2026-03-01T10:00:00.000Z",
        eventType: "user.session.start",
        actor: { id: "00u1", type: "User", alternateId: "alice@example.test" },
        client: { ipAddress: "203.0.113.10" },
        outcome: { result: "FAILURE" },
      }),
    );
    expectHashed(parseOktaSystemLog(text).events, text, /alice@example\.test/);
    expectHashed((await parseOktaSystemLogGated(text, recordLedger())).events, text, /alice@example\.test/);
  });

  it("Microsoft Graph activity, with a bulk-read summary beside the rows, also when the records are read before", () => {
    const text = graphJsonl(
      Array.from({ length: GRAPH_BULK_MIN }, (_, i) =>
        mgal({ n: i + 1, uri: `${G}/users/${USER}/messages/AAMkADsynthetic${String(i).padStart(8, "0")}x1` }),
      ),
    );
    const { records } = readGraphActivityRecords(text);
    for (const r of [parseGraphActivity(text), parseGraphActivity(text, { records })]) {
      expect(r.events.some((e) => e.description.startsWith("Graph API bulk mailbox read"))).toBe(true);
      expectHashed(r.events, text); // the summary itself has no envelope
    }
  });

  const webLine = (i: number): string =>
    `203.0.113.5 - - [01/Mar/2026:08:00:${String(i).padStart(2, "0")} +0000] "GET /up/g.aspx?p=${encodeURIComponent(`C:\\Data\\report-${i}.xlsx`)} HTTP/1.1" 200 512 "-" "curl/8.0"`;

  it("a web access log, with its web file transfer row", async () => {
    const text = lines(...Array.from({ length: TRANSFER_FILES }, (_, i) => webLine(i)));
    const named = [/^Web file transfer: /, /^(?!Web file transfer)/];
    expectHashed(parseCombinedLog(text).events, text, ...named);
    expectHashed((await parseCombinedLogGated(text, recordLedger())).events, text, ...named);
  });

  it("an IIS log", async () => {
    const text = [
      "#Software: Microsoft Internet Information Services 10.0",
      "#Version: 1.0",
      "#Date: 2026-03-01 08:00:00",
      "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken",
      "2026-03-01 08:00:00 192.0.2.10 GET /index.html - 443 - 203.0.113.5 curl/8.0 - 200 0 0 5",
      "",
    ].join("\r\n");
    expectHashed(parseCombinedLog(text).events, text, /index\.html/);
    expectHashed((await parseCombinedLogGated(text, recordLedger())).events, text, /index\.html/);
  });

  it("Application Gateway access and WAF rows, also when the records are read before", () => {
    const text = `${agwJsonl([accessRow(1), wafRow(2)])}\n`;
    const { records } = readCloudRecords(text);
    for (const r of [parseAppGateway(text), parseAppGateway(text, { records })]) {
      const importers = r.events.map((e) => e.canonical?.producer.importer);
      expect(new Set(importers)).toEqual(new Set(["azure-app-gateway", "azure-app-gateway-waf"]));
      expectHashed(r.events, text);
    }
  });

  it("Graph and gateway records with no text (the streamed import) carry no hash of the empty string", () => {
    const graph = parseGraphActivity("", { records: [mgal({ n: 1 })] }).events;
    const gateway = parseAppGateway("", { records: [accessRow(1), wafRow(2)] }).events;
    expect(hashes(graph)).toEqual(new Set([undefined]));
    expect(hashes(gateway)).toEqual(new Set([undefined]));
  });

  it("Azure Storage logs, with a read summary beside the rows", async () => {
    const text = lines(...sasBurstRows().map((r) => JSON.stringify(r)));
    const direct = parseAzureStorageLog(text).events;
    const gated = (await parseAzureStorageLogGated(text, recordLedger())).events;
    for (const events of [direct, gated]) {
      expect(events.some((e) => !e.canonical)).toBe(true); // the read summary has no envelope
      expectHashed(events, text);
    }
  });

  it("FortiGate and PAN-OS VPN sign-ins", async () => {
    const forti = lines(fortiFail(10, 0), fortiSuccess(10, 5));
    expectHashed(parseFortigateLog(forti).events, forti);
    expectHashed((await parseFortigateLogProgress(forti, recordLedger())).events, forti);
    const panos = lines(panosGp(10, 0), panosGp(10, 5, "success"));
    expectHashed(parsePanosLog(panos).events, panos);
    expectHashed((await parsePanosLogProgress(panos, recordLedger())).events, panos);
  });

  it("AWS, Azure and Google Cloud flow logs", async () => {
    const aws = lines(awsFlowLine(1, 1000), awsFlowLine(2, 1000));
    expectHashed(parseAwsFlowLog(aws).events, aws);
    expectHashed((await parseAwsFlowLogGated(aws, recordLedger())).events, aws);
    const azureFlow = `${azureFlowBlob([azureTuple(1, "B", "10.0.0.6", "198.51.100.7")])}\n`;
    expectHashed(parseAzureFlowLog(azureFlow).events, azureFlow);
    expectHashed((await parseAzureFlowLogGated(azureFlow, recordLedger())).events, azureFlow);
    const gcpFlow = lines(
      JSON.stringify({
        insertId: "flow-1",
        logName: "projects/p1/logs/compute.googleapis.com%2Fvpc_flows",
        resource: { type: "gce_subnetwork", labels: { project_id: "p1" } },
        timestamp: "2026-03-01T10:00:05Z",
        jsonPayload: {
          connection: {
            src_ip: "10.128.0.2",
            dest_ip: "203.0.113.9",
            src_port: 51234,
            dest_port: 443,
            protocol: 6,
          },
          reporter: "SRC",
          bytes_sent: "8420",
          packets_sent: "12",
          start_time: "2026-03-01T09:59:58Z",
          end_time: "2026-03-01T10:00:03Z",
        },
      }),
    );
    expectHashed(parseGcpFlowLog(gcpFlow).events, gcpFlow);
  });

  it("Sentinel Linux: audit, Sysmon and connection rows name the export, not text rebuilt from it", () => {
    const syslog = (message: string, processName: string) =>
      JSON.stringify({
        TimeGenerated: "2026-03-01T10:00:00Z",
        EventTime: "2026-03-01T10:00:00Z",
        Computer: "host-a",
        HostName: "host-a",
        Facility: "user",
        SeverityLevel: "info",
        ProcessName: processName,
        SyslogMessage: message,
        Type: "Syslog",
      });
    const audit =
      'type=AUOMS_EXECVE audit(1772359200.100:1): SchemaVersion="1" syscall=execve success=yes exit=0 pid=1 user=tomcat uid=1001 comm="whoami" exe="/usr/bin/whoami" cmdline="whoami" redactors= containerid=';
    const sysmon =
      '<Event><System><Provider Name="Linux-Sysmon" Guid="{00000000-0000-0000-0000-000000000001}"/><EventID>1</EventID><TimeCreated SystemTime="2026-03-01T10:00:01.000000000Z"/><EventRecordID>1</EventRecordID><Channel>Linux-Sysmon/Operational</Channel><Computer>host-a</Computer></System><EventData><Data Name="UtcTime">2026-03-01 10:00:01.000</Data><Data Name="ProcessId">17791</Data><Data Name="Image">/bin/bash</Data><Data Name="CommandLine">bash -c id</Data><Data Name="User">tomcat</Data></EventData></Event>';
    const connection = JSON.stringify({
      TimeGenerated: "2026-03-01T10:00:02Z",
      Computer: "host-a",
      Direction: "outbound",
      ProcessName: "java",
      SourceIp: "192.0.2.5",
      DestinationIp: "192.0.2.6",
      DestinationPort: 1389,
      Protocol: "tcp",
      RemoteIp: "192.0.2.6",
      BytesSent: 129,
      BytesReceived: 196,
      LinksEstablished: 1,
      LinksTerminated: 1,
      Type: "VMConnection",
    });
    const text = lines(syslog(audit, "auoms"), syslog(sysmon, "sysmon"), connection);
    const { events } = parseSentinelLinux(text);
    expect(events.filter((e) => e.canonical)).toHaveLength(3);
    expectHashed(events, text, /whoami/, /bash -c id/, /192\.0\.2\.6/);
  });
});
