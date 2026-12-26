import { describe, it, expect, beforeAll } from "vitest";
import request from "supertest";
import { allEvents, importLog, logLedgerApp, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import { gwsLoginFailure, ndjson, oktaFailure } from "../helpers/providerLogFixtures.js";
import { sourceArtifactHash } from "../../src/analysis/canonicalEvent.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4191: third-party records inside a CrowdStrike Next-Gen SIEM export. Each row cites the record's
// place in the uploaded file and that file's hash. Synthetic records only: record `i` of an upload is
// dated `i` minutes into one hour, so a row's own time says which record it came from.

type Row = Record<string, unknown>;

const START = Date.parse("2026-03-01T11:00:00.000Z");
const at = (i: number, start = START): string => new Date(start + i * 60_000).toISOString();

const wrap = (i: number, repo: string, inner: Row): Row => ({
  "@timestamp": START + i * 60_000,
  "@rawstring": JSON.stringify(inner),
  "#repo": repo,
  "#type": repo,
});
const sensor = (i: number): Row => ({
  "#event_simpleName": "DnsRequest",
  aid: "0123456789abcdef0123456789abcdef",
  ComputerName: "WS-TEST",
  ContextTimeStamp: String((START + i * 60_000) / 1000),
  DomainName: `host${i}.example.com`,
  "#repo": "base_sensor",
});
const okta = (i: number): Row =>
  oktaFailure(i, {
    published: at(i),
    actor: { id: `u${i}`, type: "User", alternateId: `user${i}@example.test` },
  });
const signIn = (i: number, account: string, start = START): Row => ({
  id: `si-${account}`,
  createdDateTime: at(i, start),
  userPrincipalName: `${account}@example.test`,
  appDisplayName: "Azure CLI",
  ipAddress: "198.51.100.9",
  status: { errorCode: 50126 },
  resourceTenantId: "tenant-a",
});
const windowsLogon = (i: number): Row => ({
  "@timestamp": at(i),
  winlog: {
    channel: "Security",
    provider_name: "Microsoft-Windows-Security-Auditing",
    event_id: 4625,
    record_id: 1000 + i,
    computer_name: "SRV-TEST",
    event_data: {
      TargetUserName: `user${i}`,
      TargetDomainName: "TEST",
      LogonType: "3",
      IpAddress: "192.0.2.44",
    },
  },
});
const trail = (i: number): Row => ({
  eventVersion: "1.08",
  eventTime: at(i),
  eventSource: "iam.amazonaws.com",
  eventName: "CreateUser",
  eventID: `trail-${i}`,
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.20",
  userIdentity: { type: "IAMUser", userName: "ops", arn: "arn:aws:iam::111122223333:user/ops" },
  requestParameters: { userName: `new${i}` },
});
const dns = (i: number): Row => ({
  Type: "ASimDnsActivityLogs",
  EventSchema: "Dns",
  TimeGenerated: at(i),
  DnsQuery: `q${i}.example.com`,
  DnsQueryTypeName: "A",
  SrcIpAddr: "192.0.2.61",
  EventProduct: "Azure Firewall",
});
const suricata = (i: number): Row => ({
  timestamp: at(i),
  event_type: "alert",
  src_ip: "203.0.113.5",
  src_port: 40000,
  dest_ip: "192.0.2.10",
  dest_port: 443,
  proto: "TCP",
  alert: { signature: `ET TEST rule ${i}`, signature_id: 2000000 + i, severity: 1, category: "Test" },
});
const SA = "svc@acme.iam.gserviceaccount.com";
const gcp = (
  i: number,
  methodName: string,
  serviceName: string,
  over: Row,
  by = "alice@example.com",
): Row => ({
  timestamp: at(i),
  insertId: `g-${i}`,
  logName: "projects/acme/logs/cloudaudit.googleapis.com%2Factivity",
  resource: { type: "service_account", labels: { project_id: "acme" } },
  protoPayload: {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    serviceName,
    methodName,
    authenticationInfo: { principalEmail: by },
    requestMetadata: { callerIp: "203.0.113.10" },
    status: {},
    ...over,
  },
});
const grant = (i: number): Row =>
  gcp(i, "google.iam.admin.v1.SetIAMPolicy", "iam.googleapis.com", {
    resourceName: `projects/acme/serviceAccounts/${SA}`,
    serviceData: {
      policyDelta: {
        bindingDeltas: [
          { action: "ADD", role: "roles/iam.serviceAccountTokenCreator", member: "user:mallory@example.net" },
        ],
      },
    },
  });
const newKey = (i: number): Row =>
  gcp(i, "google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com", {
    resourceName: `projects/acme/serviceAccounts/${SA}`,
    request: { name: `projects/acme/serviceAccounts/${SA}` },
    response: { name: `projects/acme/serviceAccounts/${SA}/keys/abc123`, keyType: "USER_MANAGED" },
  });

const MIXED: Row[] = [
  sensor(0),
  wrap(1, "3pi_okta", okta(1)),
  wrap(2, "3pi_entra", signIn(2, "acct2")),
  wrap(3, "3pi_windows", windowsLogon(3)),
  sensor(4),
  wrap(5, "3pi_aws", trail(5)),
  wrap(6, "3pi_dns", dns(6)),
  wrap(7, "3pi_okta", okta(7)),
  wrap(8, "3pi_suricata", suricata(8)),
  wrap(9, "3pi_gcp", grant(9)),
  wrap(10, "3pi_dns", dns(10)),
  wrap(11, "3pi_windows", windowsLogon(11)),
  wrap(12, "3pi_gcp", newKey(12)),
  wrap(13, "3pi_aws", trail(13)),
  wrap(14, "3pi_entra", signIn(14, "acct14")),
  wrap(15, "3pi_suricata", suricata(15)),
];

const pointers = (e: ForensicEvent) => e.canonical?.evidence.rawRecords ?? [];
const isSummary = (e: ForensicEvent) =>
  (e.count ?? 1) > 1 || e.description.startsWith("GCP service account join");
// Azure DNS rows count their records from one, in every upload.
const placeOf = (e: ForensicEvent): number => {
  const [p] = pointers(e);
  const n = Number(/^(?:record|row):(\d+)/.exec(p.locator)?.[1]);
  return p.source.startsWith("azure-dns:") ? n - 1 : n;
};
const minuteOf = (e: ForensicEvent) => (Date.parse(e.timestamp) - START) / 60_000;

describe("a mixed CrowdStrike export (#4191)", () => {
  const text = ndjson(MIXED);
  let h: Awaited<ReturnType<typeof logLedgerApp>>;
  let events: ForensicEvent[];
  beforeAll(async () => {
    h = await logLedgerApp();
    await importLog(h, text, "mixed.ndjson");
    events = await allEvents(h);
  });

  it("each row cites the record it came from", () => {
    // A row with no pointer of its own (a Falcon alert note, a generic row) is stored as `event:<id>`.
    const rows = events.filter(
      (e) => /^(?:record|row):/.test(pointers(e)[0]?.locator ?? "") && !isSummary(e),
    );
    const sources = new Set(rows.map((e) => pointers(e)[0].source.replace(/:.*/, "")));
    expect(sources).toEqual(
      new Set([
        "aws-cloudtrail",
        "azure-dns",
        "crowdstrike",
        "gcp-audit",
        "m365-signin",
        "ndjson", // Windows events, read by the SIEM importer
        "okta-system-log",
        "suricata-eve",
      ]),
    );
    expect(rows).toHaveLength(MIXED.length);
    expect(rows.map((e) => [e.description, placeOf(e)])).toEqual(
      rows.map((e) => [e.description, minuteOf(e)]),
    );
  });

  it("each field's pointer names a record the row cites", () => {
    for (const e of events) {
      const cited = new Set(pointers(e).map((p) => p.locator));
      const inFields = JSON.stringify([e.canonical?.fieldProvenance, e.canonical?.fieldProvenanceDefaults]);
      for (const [m] of inFields.matchAll(/(?:record|row):\d+[^"]*/g)) expect(cited).toContain(m);
    }
  });

  it("each row with a file hash has the upload's", () => {
    const hashes = events.flatMap((e) => e.canonical?.evidence.sourceArtifactHash ?? []);
    expect(hashes.length).toBeGreaterThan(5);
    expect(new Set(hashes)).toEqual(new Set([sourceArtifactHash(text)]));
  });

  it("the Google Cloud summary row's text cites the upload's records", () => {
    const join = events.find((e) => e.description.startsWith("GCP service account join"))!;
    const cited = pointers(join).map((p) => p.locator);
    const inText = new Set(join.description.match(/record:\d+/g));
    expect(new Set(cited)).toEqual(new Set(["record:9", "record:12"]));
    expect(inText).toEqual(new Set(["record:9", "record:12"]));
  });

  it("the source-records page cites the upload's records", async () => {
    const row = events.find((e) => e.description.includes("user7@example.test") && e.sourceRecords)!;
    const page = await request(h.app).get(`/cases/c1/source-records/${row.sourceRecords!.group}`);
    expect(page.body.members.map((m: { locator: string }) => m.locator)).toEqual(["record:7"]);
  });

  it("the stored sign-ins cite the upload's records", async () => {
    const { observations } = await h.signIns.queryPage("c1", {});
    const byAccount = new Map(observations.map((o) => [o.account, o.locator]));
    expect(byAccount.get("acct2@example.test")).toBe("record:2");
    expect(byAccount.get("acct14@example.test")).toBe("record:14");
  });
});

describe("a password spray across two mixed exports (#4191)", () => {
  // Twenty minutes apart: too slow for a burst, and each upload alone is below five accounts.
  const upload = (first: number, accounts: string[]): Row[] =>
    accounts.flatMap((a, k) => [
      sensor(first + k),
      wrap(first + k, "3pi_entra", { ...signIn(0, a), createdDateTime: at((first + k) * 20) }),
    ]);
  const spray = async (h: LogLedgerApp) =>
    (await allEvents(h)).find((e) => e.description.includes("across 2 uploads"))!;

  it("cites the earlier upload's sign-ins under its import and its own by place", async () => {
    const h = await logLedgerApp();
    await importLog(h, ndjson(upload(0, ["a1", "a2", "a3"])), "one.ndjson");
    await importLog(h, ndjson(upload(3, ["b1", "b2", "b3"])), "two.ndjson");
    const { observations } = await h.signIns.queryPage("c1", {});
    const batch = observations.find((o) => o.account === "a1@example.test")!.importBatch;
    expect(pointers(await spray(h)).map((p) => p.locator)).toEqual([
      `${batch}:record:1`,
      `${batch}:record:3`,
      `${batch}:record:5`,
      "record:1",
      "record:3",
      "record:5",
    ]);
  });
});

describe("exports of one kind (#4191)", () => {
  it("a wrapped export of one vendor carries the upload's hash", async () => {
    const h = await logLedgerApp();
    const text = ndjson([0, 1].map((i) => wrap(i, "3pi_aws", trail(i))));
    await importLog(h, text, "aws.ndjson");
    const rows = (await allEvents(h)).filter((e) => e.canonical?.evidence.sourceArtifactHash);
    expect(rows.length).toBeGreaterThan(0);
    for (const e of rows) expect(e.canonical!.evidence.sourceArtifactHash).toBe(sourceArtifactHash(text));
  });

  it("a plain Okta file keeps its own numbering", async () => {
    const h = await logLedgerApp();
    await importLog(h, ndjson([okta(0), okta(1)]), "okta.json");
    const rows = (await allEvents(h)).filter((e) => e.sources?.includes("Okta"));
    expect(rows.map((e) => [pointers(e)[0].locator, minuteOf(e)])).toEqual(
      rows.map((e) => [`record:${minuteOf(e)}`, minuteOf(e)]),
    );
    expect(rows).toHaveLength(2);
  });
});

describe("one Google Workspace record in an export (#4200)", () => {
  const activity = (i: number) =>
    gwsLoginFailure(i, {
      id: { time: at(i), uniqueQualifier: "7", applicationName: "login", customerId: "C0test" },
      events: [{ type: "login", name: "suspicious_login" }],
    });
  it.each([
    ["beside an Okta record", [wrap(0, "3pi_okta", okta(0)), wrap(1, "3pi_workspace", activity(1))], 1],
    ["alone", [wrap(0, "3pi_workspace", activity(0))], 0],
  ])("%s: a High row with its account, address, time and place", async (_name, records, place) => {
    const h = await logLedgerApp();
    const text = ndjson(records);
    await importLog(h, text, "mixed.ndjson");
    const rows = (await allEvents(h)).filter((e) => e.sources?.includes("Google Workspace"));
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("High");
    expect(rows[0].timestamp).toBe(at(place));
    expect(rows[0].description).toContain("bob@example.test");
    expect(rows[0].description).toContain("198.51.100.7");
    expect(pointers(rows[0]).map((p) => p.locator)).toEqual([`record:${place}/event:0`]);
    expect(rows[0].canonical?.evidence.sourceArtifactHash).toBe(sourceArtifactHash(text));
  });
});

describe("whole Google Workspace API pages in an export (#4206)", () => {
  const activity = (i: number) =>
    gwsLoginFailure(i, {
      id: { time: at(i), uniqueQualifier: `${i}`, applicationName: "login", customerId: "C0test" },
      actor: { email: `user${i}@example.test`, profileId: `${i}` },
      events: [{ type: "login", name: "suspicious_login" }],
    });
  const page = (over: Row): Row => ({ kind: "admin#reports#activities", etag: "e", ...over });

  it("each activity cites the export row that holds its page", async () => {
    const h = await logLedgerApp();
    const records = [
      wrap(0, "3pi_workspace", page({})),
      wrap(1, "3pi_workspace", page({ items: [activity(10), activity(11)] })),
      wrap(2, "3pi_okta", okta(2)),
      wrap(3, "3pi_workspace", page({ items: [activity(30)] })),
    ];
    await importLog(h, ndjson(records), "mixed.ndjson");
    const rows = (await allEvents(h)).filter((e) => e.sources?.includes("Google Workspace"));
    const cited = rows.map((e) => [minuteOf(e), pointers(e).map((p) => p.locator)]);
    expect(cited.sort((a, b) => Number(a[0]) - Number(b[0]))).toEqual([
      [10, ["record:1/event:0"]],
      [11, ["record:1/event:0"]],
      [30, ["record:3/event:0"]],
    ]);
  });

  it("an export that holds only an empty page adds nothing", async () => {
    const h = await logLedgerApp();
    const note = await importLog(h, ndjson([wrap(0, "3pi_workspace", page({}))]), "empty.ndjson");
    expect(note).toContain("no events");
    expect(await allEvents(h)).toHaveLength(0);
  });
});
