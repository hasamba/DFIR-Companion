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
