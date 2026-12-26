import { describe, expect, it } from "vitest";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { parseMdeHunting } from "../../src/analysis/mdeHuntingImport.js";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";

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
