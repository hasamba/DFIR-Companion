import { describe, expect, it } from "vitest";
import {
  streamProvider,
  type Preliminary,
  type StreamKind,
} from "../../src/analysis/ingest/cloudStreamProviders.js";
import { createOutputBudget, type OutputBudgets } from "../../src/analysis/cloudOutputBudget.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { GD_ACCOUNT, gdFinding } from "../helpers/guardDutyFixtures.js";

// #4210 — past the row limits of a streamed import, a counted row never shows one resource or one
// operation for records that have different ones. The provider's own mapper and facts are used, so
// what a limit counts by and what the row says are checked together. Synthetic records only.

type Row = Record<string, unknown>;

const small = (over: Partial<OutputBudgets> = {}): OutputBudgets => ({
  mediumPerRuleActor: 2,
  mediumMax: 100,
  aggregateGroupsMax: 100,
  coarseGroupsMax: 100,
  failedReadsPerActor: 10,
  superRows: 0,
  ...over,
});

/** Records through a provider's prepare, mapper and facts into the budget, as a streamed batch goes. */
function route(kind: StreamKind, raw: Row[], budgets: OutputBudgets) {
  const provider = streamProvider(kind);
  const learner = provider.preliminary?.({});
  learner?.add?.(raw);
  const pre: Preliminary = learner?.finish() ?? {};
  const records = provider.prepare(raw, pre);
  const { mapped, rowRecords } = provider.map(records, { base: 0 }, pre);
  const budget = createOutputBudget({ budgets });
  mapped.forEach((row, i) => budget.route(row, provider.facts(records[rowRecords[i]])));
  return budget.finish();
}
const total = (rows: SiemEvent[]) => rows.reduce((n, e) => n + (e.count ?? 1), 0);
/** Records per value of `re`'s first group in the row texts; "none" when a text does not have it. */
function tally(rows: SiemEvent[], re: RegExp): Record<string, number> {
  const out: Record<string, number> = {};
  for (const e of rows) {
    const key = re.exec(e.description)?.[1] ?? "none";
    out[key] = (out[key] ?? 0) + (e.count ?? 1);
  }
  return out;
}

const SUB = "/subscriptions/00000000-0000-4000-8000-000000000001";
const OPS = ["DISKS/WRITE", "DISKS/DELETE", "SNAPSHOTS/WRITE", "IMAGES/WRITE"].map(
  (op) => `MICROSOFT.COMPUTE/${op}`,
);
const at = (i: number) => new Date(Date.UTC(2026, 2, 4, 10, 0, i)).toISOString();

// Each row comes from its own address: the importer merges one caller's rows from one address itself.
/** A failed call as Log Analytics exports the Activity Log (table AzureActivity). */
const logAnalytics = (i: number, op: string, over: Row = {}): Row => ({
  TimeGenerated: at(i),
  OperationNameValue: op,
  Caller: "ops@example.com",
  CallerIpAddress: `203.0.113.${i + 1}`,
  ActivityStatusValue: "Failure",
  ActivitySubstatusValue: "Conflict",
  CategoryValue: "Administrative",
  EventDataId: `ev-${i}`,
  CorrelationId: `corr-${i}`,
  ResourceId: `${SUB}/resourceGroups/rg/providers/Microsoft.Compute/disks/d-${i}`,
  Type: "AzureActivity",
  ...over,
});

/** The same call as a diagnostic setting writes it (PT1H.json): the caller is in the token claims. */
const diagnostic = (i: number, claims: Row): Row => ({
  time: at(i),
  resourceId: `${SUB}/resourceGroups/rg/providers/Microsoft.Compute/disks/d-${i}`,
  operationName: OPS[0],
  category: "Administrative",
  resultType: "Failure",
  resultSignature: "Failed.Conflict",
  callerIpAddress: `203.0.113.${i + 1}`,
  correlationId: `corr-${i}`,
  identity: { claims },
  properties: { eventCategory: "Administrative" },
});

describe("Azure Activity rows past the row limits hold one operation (#4210)", () => {
  const EACH = Object.fromEntries(OPS.map((op) => [op, 5]));

  it.each([
    ["no OperationName column", {}],
    ["an empty OperationName column", { OperationName: "" }],
  ])("Log Analytics rows with %s", (_name, over) => {
    const raw = Array.from({ length: 20 }, (_, i) => logAnalytics(i, OPS[i % 4], over));
    const { individual, aggregates } = route("cloud", raw, small());
    expect(tally([...individual, ...aggregates], /^Azure (\S+) by /)).toEqual(EACH);
    expect(individual).toHaveLength(8);
    expect(aggregates.map((e) => e.count)).toEqual([3, 3, 3, 3]);
  });

  it("past the import limit, the row text starts with its operation", () => {
    const raw = Array.from({ length: 20 }, (_, i) =>
      logAnalytics(i, OPS[i % 4], { CallerIpAddress: "203.0.113.4" }),
    );
    const { aggregates } = route("cloud", raw, small({ mediumMax: 0 }));
    expect(tally(aggregates, /^(\S+) from 203\.0\.113\.4: /)).toEqual(EACH);
  });

  it("the limit counts by the operation the row text names, in every export shape", () => {
    const { facts } = streamProvider("cloud");
    const rest = { operationName: { value: OPS[0] } };
    expect(facts(rest).rule).toBe(OPS[0]);
    expect(facts(diagnostic(1, {})).rule).toBe(OPS[0]);
    expect(facts(logAnalytics(1, OPS[1])).rule).toBe(OPS[1]);
    expect(facts({ protoPayload: { methodName: "storage.buckets.update" } }).rule).toBe(
      "storage.buckets.update",
    );
    const both = logAnalytics(1, OPS[1], { OperationName: "Delete Disk" });
    const { individual } = route("cloud", [both], small());
    expect(individual[0].description).toContain(`Azure ${facts(both).rule} by `);
  });

  it("diagnostic-settings rows of two callers are never one row", () => {
    const upn = { "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "ops@example.com" };
    const app = { appid: "00000000-0000-4000-8000-0000000000aa" };
    const raw = Array.from({ length: 20 }, (_, i) => diagnostic(i, i % 2 ? app : upn));
    const { individual, aggregates } = route("cloud", raw, small());
    expect(tally([...individual, ...aggregates], / by (\S+) from /)).toEqual({
      "ops@example.com": 10,
      [app.appid]: 10,
    });
    expect(aggregates.map((e) => e.count)).toEqual([8, 8]);
  });
});

/** A finding on instance `host`, with its own id. */
let serial = 0;
const onInstance = (host: string, over: Row = {}): Row =>
  gdFinding(++serial, {
    Resource: { ResourceType: "Instance", InstanceDetails: { InstanceId: host } },
    Description: `EC2 instance ${host} is performing outbound port scans against remote hosts.`,
    ...over,
  });
const HOSTS = ["i-0aaa", "i-0bbb", "i-0ccc"];
const spread = (n: number, over: Row = {}) =>
  Array.from({ length: n }, (_, i) => onInstance(HOSTS[i % HOSTS.length], over));
const PER_HOST = { "i-0aaa": 5, "i-0bbb": 5, "i-0ccc": 5 };
const HOST_RE = /— Instance (i-\w+) \(/;

describe("GuardDuty findings past the row limits hold one resource (#4210)", () => {
  it.each([
    ["the limit per finding type and resource", {}],
    ["the limit per import", { mediumMax: 1 }],
    ["the limit on detailed groups", { mediumMax: 0, aggregateGroupsMax: 0 }],
  ])("past %s, text and machine name the same instance", (_name, over) => {
    const { individual, aggregates } = route("guardduty", spread(15), small(over));
    const rows = [...individual, ...aggregates];
    expect(tally(rows, HOST_RE)).toEqual(PER_HOST);
    expect(aggregates).toHaveLength(3);
    for (const e of rows) {
      const host = HOST_RE.exec(e.description)?.[1];
      expect(e.asset).toBe(`Instance ${host}`);
      expect(e.message).toContain(`EC2 instance ${host} `);
      expect(e.description).not.toContain("example:");
    }
  });

  it("Low findings stay one resource per row when the detailed groups are used up", () => {
    const { aggregates } = route("guardduty", spread(15, { Severity: 2 }), small({ aggregateGroupsMax: 0 }));
    expect(aggregates).toHaveLength(3);
    expect(aggregates.every((e) => e.severity === "Low")).toBe(true);
    expect(tally(aggregates, HOST_RE)).toEqual(PER_HOST);
  });

  it("one finding type on many instances does not use up one instance's room", () => {
    const raw = Array.from({ length: 30 }, (_, i) => onInstance(`i-0d${i}`));
    const { individual, aggregates } = route("guardduty", raw, small());
    expect(individual).toHaveLength(30);
    expect(aggregates).toHaveLength(0);
  });

  it("with no group left, the row names no type and no resource", () => {
    const budgets = small({ mediumMax: 0, aggregateGroupsMax: 0, coarseGroupsMax: 0 });
    const { aggregates } = route("guardduty", spread(9), budgets);
    expect(aggregates).toHaveLength(1);
    const [row] = aggregates;
    expect(row.count).toBe(9);
    expect(row.timestamp).toBeTruthy();
    expect(row.description).toMatch(
      /^GuardDuty findings of several types or resources \[aggregated: 9 row\(s\)/,
    );
    for (const field of ["asset", "message", "srcIp"]) expect(row).not.toHaveProperty(field);
    expect(JSON.stringify(row)).not.toMatch(/i-0|Recon|203\.0\.113/);
  });

  it("one user name in two accounts is two rows", () => {
    const key = (AccountId: string) =>
      gdFinding(++serial, {
        AccountId,
        Type: "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
        Resource: { ResourceType: "AccessKey", AccessKeyDetails: { UserName: "ops" } },
      });
    const raw = Array.from({ length: 10 }, (_, i) => key(i % 2 ? GD_ACCOUNT : "111122223333"));
    const { aggregates } = route("guardduty", raw, small());
    expect(aggregates.map((e) => e.count)).toEqual([3, 3]);
    expect(tally(aggregates, /\(account (\d+)/)).toEqual({ [GD_ACCOUNT]: 3, "111122223333": 3 });
  });

  it("many findings on one instance are counted, and the row and the count say by what", () => {
    const raw = Array.from({ length: 7 }, () => onInstance("i-0aaa"));
    const { aggregates, disclosure } = route("guardduty", raw, small());
    expect(aggregates).toHaveLength(1);
    expect(aggregates[0].count).toBe(5);
    expect(aggregates[0].description).toContain("Medium budget per finding type and resource reached]");
    expect(disclosure.findingsPastBudget).toBe(5);
    expect(disclosure.mediumOverflow.ruleActorBudget).toBe(0);
  });

  it("High findings stay one row each and are not alert records", () => {
    const raw = Array.from({ length: 6 }, () => onInstance("i-0aaa", { Severity: 8 }));
    const { individual, aggregates, disclosure } = route("guardduty", raw, small());
    expect(individual).toHaveLength(6);
    expect(aggregates).toHaveLength(0);
    expect(disclosure.alertUpdatesJoined).toBe(0);
  });

  it("never stores the grouping value on an event, and counts every record", () => {
    const { individual, aggregates } = route("guardduty", spread(15), small());
    expect(total([...individual, ...aggregates])).toBe(15);
    for (const e of [...individual, ...aggregates]) expect(e).not.toHaveProperty("subject");
  });
});

// #4235 — a Key Vault record names its caller in its token claims, not in a caller field.
const KV_VAULT = `${SUB}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-example`;
const APP_A = "00000000-0000-4000-8000-0000000000a1";
const APP_B = "00000000-0000-4000-8000-0000000000b2";
const USUAL_IP = "198.51.100.20";
const UNUSUAL_IP = "203.0.113.77";

interface KvCall {
  i: number;
  op?: string;
  app?: string;
  ip?: string;
  refused?: boolean;
  upn?: string;
  vm?: string;
}
type KvShape = (call: KvCall) => Row;
const kvUri = (i: number) => `https://kv-example.vault.azure.net/secrets/item-${i}/1`;
const vmId = (vm: string) => `${SUB}/resourcegroups/rg/providers/Microsoft.Compute/virtualMachines/${vm}`;

/** A vault call as Log Analytics exports it (table AzureDiagnostics, flattened claim columns). */
const kvLogAnalytics: KvShape = ({
  i,
  op = "SecretGet",
  app = APP_A,
  ip = UNUSUAL_IP,
  refused,
  upn,
  vm,
}) => ({
  TimeGenerated: at(i),
  ResourceId: KV_VAULT,
  Category: "AuditEvent",
  ResourceProvider: "MICROSOFT.KEYVAULT",
  OperationName: op,
  ResultType: "Success",
  ResultSignature: refused ? "Forbidden" : "OK",
  httpStatusCode_d: refused ? 403 : 200,
  CorrelationId: `kv-${i}`,
  CallerIPAddress: ip,
  id_s: op === "SecretGet" ? kvUri(i) : "",
  identity_claim_appid_g: app,
  identity_claim_idtyp_s: upn ? "user" : "app",
  identity_claim_upn_s: upn ?? "",
  identity_claim_xms_mirid_s: vm ? vmId(vm) : "",
  Type: "AzureDiagnostics",
});

/** The same call as a diagnostic setting writes it (PT1H.json): `identity.claim`, `properties`. */
const kvDiagnostic: KvShape = ({ i, op = "SecretGet", app = APP_A, ip = UNUSUAL_IP, refused, upn, vm }) => ({
  time: at(i),
  resourceId: KV_VAULT,
  operationName: op,
  category: "AuditEvent",
  resultType: "Success",
  resultSignature: refused ? "Forbidden" : "OK",
  correlationId: `kv-${i}`,
  callerIpAddress: ip,
  identity: {
    claim: {
      appid: app,
      idtyp: upn ? "user" : "app",
      ...(upn ? { upn } : {}),
      ...(vm ? { xms_mirid: vmId(vm) } : {}),
    },
  },
  properties: { id: op === "SecretGet" ? kvUri(i) : "", httpStatusCode: refused ? 403 : 200 },
});
const KV_SHAPES: Array<[string, KvShape]> = [
  ["Log Analytics", kvLogAnalytics],
  ["PT1H.json", kvDiagnostic],
];

describe.each(KV_SHAPES)("Key Vault reads past the row limits hold one identity, %s (#4235)", (_name, kv) => {
  /** Each application's one earlier call, from its usual address: a later new address is then unusual. */
  const usual = [APP_A, APP_B].map((app, i) => kv({ i, op: "SecretList", app, ip: USUAL_IP }));
  const reads = (rows: SiemEvent[]) => rows.filter((e) => /^Azure SecretGet /.test(e.description));
  const CALLER_RE = / by (\S+) from /;

  it.each([
    ["allowed", false],
    ["refused", true],
  ])("many %s reads by two applications, one after the other's call", (_outcome, refused) => {
    const raw = Array.from({ length: 20 }, (_, i) => kv({ i: i + 2, app: i % 2 ? APP_B : APP_A, refused }));
    const { individual, aggregates } = route("cloud", [...usual, ...raw], small());
    const rows = reads([...individual, ...aggregates]);
    expect(rows.every((e) => e.severity === "Medium")).toBe(true);
    expect(rows.every((e) => e.description.includes("refused (403)") === refused)).toBe(true);
    expect(tally(rows, CALLER_RE)).toEqual({ [APP_A]: 10, [APP_B]: 10 });
    expect(reads(aggregates).map((e) => e.count)).toEqual([8, 8]);
  });

  it("an application that starts after another used its limit has its own detail rows", () => {
    const raw = Array.from({ length: 20 }, (_, i) => kv({ i: i + 2, app: i < 10 ? APP_A : APP_B }));
    const { individual, aggregates } = route("cloud", [...usual, ...raw], small());
    expect(tally(reads(individual), CALLER_RE)).toEqual({ [APP_A]: 2, [APP_B]: 2 });
    expect(tally(reads(aggregates), CALLER_RE)).toEqual({ [APP_A]: 8, [APP_B]: 8 });
  });

  it("the limit counts by the caller the row text names", () => {
    const { facts } = streamProvider("cloud");
    const calls: KvCall[] = [
      { i: 1 },
      { i: 2, vm: "vm-example" },
      { i: 3, upn: "one@example.com" },
      { i: 4, upn: "two@example.com" },
    ];
    const actors = calls.map((call) => {
      const { actor } = facts(kv(call));
      const { individual, aggregates } = route("cloud", [kv(call)], small());
      expect([...individual, ...aggregates][0].description).toContain(` by ${actor} from ${UNUSUAL_IP}`);
      return actor;
    });
    expect(actors).toEqual([
      APP_A,
      `${APP_A} (managed identity of vm-example)`,
      "one@example.com",
      "two@example.com",
    ]);
  });
});

describe("other cloud records keep the caller they state (#4235)", () => {
  it.each<[string, Row, string]>([
    ["an Activity Log row", logAnalytics(1, OPS[0]), "ops@example.com"],
    [
      "a management call on a vault",
      logAnalytics(1, "MICROSOFT.KEYVAULT/VAULTS/WRITE", { ResourceId: KV_VAULT }),
      "ops@example.com",
    ],
    [
      "a Google Cloud record",
      {
        protoPayload: {
          methodName: "storage.buckets.update",
          authenticationInfo: { principalEmail: "ops@example.com" },
        },
      },
      "ops@example.com",
    ],
    ["a row that names no caller", logAnalytics(1, OPS[0], { Caller: "" }), ""],
  ])("%s", (_name, rec, actor) => {
    expect(streamProvider("cloud").facts(rec).actor).toBe(actor);
  });
});

describe("a counted GuardDuty row says when its remote addresses differ (#4235)", () => {
  const DIFFER = "; the remote addresses differ, this row keeps the first finding's]";
  /** A finding on `host` whose remote address is `ip` ("" = the finding names none). */
  const from = (ip: string, host = "i-0aaa", over: Row = {}): Row =>
    gdFinding(
      ++serial,
      {
        Resource: { ResourceType: "Instance", InstanceDetails: { InstanceId: host } },
        Description: `EC2 instance ${host} is performing outbound port scans against remote hosts.`,
        ...over,
      },
      {
        Action: {
          ActionType: "NETWORK_CONNECTION",
          NetworkConnectionAction: { ...(ip ? { RemoteIpDetails: { IpAddressV4: ip } } : {}) },
        },
      },
    );
  const LOW = { Severity: 2 };
  const LAST_ROW = { mediumMax: 0, aggregateGroupsMax: 0, coarseGroupsMax: 0 };
  // Which limit sent the rows there, the findings' own fields, and how many rows stay in detail.
  const STEPS: Array<[string, Partial<OutputBudgets>, Row, number]> = [
    ["the limit per finding type and resource", {}, {}, 2],
    ["the limit on detailed groups, Low findings", { aggregateGroupsMax: 0 }, LOW, 0],
    ["the limit on every group, one resource", LAST_ROW, {}, 0],
  ];

  it.each(STEPS)("past %s", (_name, over, fields, kept) => {
    const raw = Array.from({ length: 8 }, (_, i) => from(`203.0.113.${i + 1}`, "i-0aaa", fields));
    const { aggregates } = route("guardduty", raw, small(over));
    expect(aggregates).toHaveLength(1);
    expect(aggregates[0].count).toBe(8 - kept);
    expect(aggregates[0].srcIp).toBe(`203.0.113.${kept + 1}`);
    expect(aggregates[0].description).toContain(DIFFER);
  });

  it.each(STEPS)("says nothing past %s when the address is the same", (_name, over, fields) => {
    const raw = Array.from({ length: 8 }, () => from("203.0.113.9", "i-0aaa", fields));
    const { aggregates } = route("guardduty", raw, small(over));
    expect(aggregates).toHaveLength(1);
    expect(aggregates[0].srcIp).toBe("203.0.113.9");
    expect(aggregates[0].description).not.toContain("remote addresses differ");
  });

  it("says so when only the first finding, or only a later one, has no address", () => {
    const counted = (ips: string[]) =>
      route(
        "guardduty",
        ips.map((ip) => from(ip)),
        small({ mediumPerRuleActor: 0 }),
      ).aggregates[0];
    const firstHasNone = counted(["", "203.0.113.9", "203.0.113.9"]);
    expect(firstHasNone).not.toHaveProperty("srcIp");
    expect(firstHasNone.description).toContain(DIFFER);
    const laterHasNone = counted(["203.0.113.9", "", "203.0.113.9"]);
    expect(laterHasNone.srcIp).toBe("203.0.113.9");
    expect(laterHasNone.description).toContain(DIFFER);
  });

  it("a last row of several resources keeps no address, so it does not say it", () => {
    const raw = Array.from({ length: 9 }, (_, i) => from(`203.0.113.${i + 1}`, HOSTS[i % HOSTS.length]));
    const { aggregates } = route("guardduty", raw, small(LAST_ROW));
    expect(aggregates).toHaveLength(1);
    expect(aggregates[0]).not.toHaveProperty("srcIp");
    expect(aggregates[0].description).not.toContain("remote addresses differ");
  });
});

// #4241 — workload identity federation: the record names its caller in principalSubject only.
describe("rows of federated identities past the row limits hold one caller (#4241)", () => {
  const POOL =
    "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/example-ci";
  const SHORT = [`${POOL}/subject/repo:example-org/app-a`, `${POOL}/subject/repo:example-org/app-b`];
  const LONG = ["staging", "release"].map(
    (env) =>
      `${POOL}/subject/repo:example-org/${"infrastructure-deployment-".repeat(3)}tools:environment:${env}`,
  );
  /** A refused call, each from its own address, so that only the row limits can fold it. */
  const refused = (i: number, authenticationInfo: Row): Row => ({
    logName: "projects/example-project/logs/cloudaudit.googleapis.com%2Factivity",
    timestamp: at(i),
    insertId: `gcp-${i}`,
    protoPayload: {
      serviceName: "storage.googleapis.com",
      methodName: "storage.buckets.list",
      authenticationInfo,
      requestMetadata: { callerIp: `203.0.113.${i + 1}` },
      resourceName: "projects/example-project",
      status: { code: 7, message: "PERMISSION_DENIED" },
    },
  });
  const callerOf = (e: SiemEvent) => e.canonical?.actor?.id ?? "none";

  it("the limit counts by the subject, and by the e-mail when the record has both", () => {
    const { facts } = streamProvider("cloud");
    expect(facts(refused(1, { principalSubject: SHORT[0] })).actor).toBe(SHORT[0]);
    const both = { principalEmail: "ops@example.com", principalSubject: SHORT[0] };
    expect(facts(refused(1, both)).actor).toBe("ops@example.com");
  });

  it.each([
    ["short subjects, mixed", SHORT, (i: number) => i % 2],
    ["short subjects, one after the other", SHORT, (i: number) => (i < 40 ? 0 : 1)],
    ["long subjects, mixed", LONG, (i: number) => i % 2],
    ["long subjects, one after the other", LONG, (i: number) => (i < 40 ? 0 : 1)],
  ])("%s", (_name, subjects, which) => {
    const raw = Array.from({ length: 80 }, (_, i) => refused(i, { principalSubject: subjects[which(i)] }));
    const { individual, aggregates } = route("cloud", raw, small({ mediumPerRuleActor: 25 }));
    expect(individual).toHaveLength(50);
    expect(aggregates.map((e) => e.count)).toEqual([15, 15]);
    expect(new Set(aggregates.map(callerOf))).toEqual(new Set(subjects));
    expect(new Set(aggregates.map((e) => / by (\S+) from /.exec(e.description)?.[1])).size).toBe(2);
  });

  // #4258 — the e-mail is the shared service account; the delegation chain says who is behind it.
  it.each([
    ["mixed", (i: number) => i % 2],
    ["one after the other", (i: number) => (i < 40 ? 0 : 1)],
  ])("two identities behind one service account, %s", (_name, which) => {
    const behind = (principalSubject: string): Row => ({
      principalEmail: "deployer@project.example.iam.gserviceaccount.com",
      serviceAccountDelegationInfo: [{ principalSubject }],
    });
    const raw = Array.from({ length: 80 }, (_, i) => refused(i, behind(SHORT[which(i)])));
    const { individual, aggregates } = route("cloud", raw, small({ mediumPerRuleActor: 25 }));
    expect(individual).toHaveLength(50);
    expect(aggregates.map((e) => e.count)).toEqual([15, 15]);
    expect(tally(aggregates, /recorded as: (\S+?)[;\s]/)).toEqual({ [SHORT[0]]: 15, [SHORT[1]]: 15 });
  });
});

describe("AWS sessions with long names have their own row limit (#4241)", () => {
  it("two session ARNs that differ after 160 characters are never one counted row", () => {
    const arn = (end: string) =>
      `arn:aws:sts::111122223333:assumed-role/${"example-platform-".repeat(3)}deploy/${"pipeline-run-".repeat(4)}${"x".repeat(30)}${end}`;
    expect(arn("a").length).toBeGreaterThan(160);
    const call = (i: number): Row => ({
      eventVersion: "1.08",
      eventTime: at(i),
      eventID: `aws-${i}`,
      eventSource: "s3.amazonaws.com",
      eventName: "PutBucketTagging",
      awsRegion: "us-east-1",
      sourceIPAddress: `203.0.113.${i + 1}`,
      errorCode: "AccessDenied",
      readOnly: false,
      userIdentity: { type: "AssumedRole", arn: arn(i % 2 ? "b" : "a"), accountId: "111122223333" },
    });
    const raw = Array.from({ length: 20 }, (_, i) => call(i));
    const { individual, aggregates } = route("aws", raw, small());
    expect(individual).toHaveLength(4);
    expect(aggregates.map((e) => e.count)).toEqual([8, 8]);
  });
});
