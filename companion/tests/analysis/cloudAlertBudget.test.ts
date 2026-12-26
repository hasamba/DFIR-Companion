import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import {
  BUDGET_WORDS,
  createOutputBudget,
  defaultBudgets,
  type OutputBudgets,
} from "../../src/analysis/cloudOutputBudget.js";
import type { MappedEvent, SiemEvent } from "../../src/analysis/siemImport.js";

// #4154 — past the row limits of a streamed import, one Defender for Cloud alert row stands for one
// alert name on one machine, or says that it does not. Synthetic records only.

const SUB = "/subscriptions/00000000-0000-0000-0000-000000000001";
const OP = "Microsoft.Security/locations/alerts/activate/action";
let serial = 0;
const alert = (name: string, host: string, over: Record<string, unknown> = {}, id = `a-${++serial}`) => ({
  eventTimestamp: `2026-03-04T10:${String(serial % 60).padStart(2, "0")}:00Z`,
  eventDataId: `ev-${++serial}`,
  eventName: { value: name },
  operationName: { value: OP },
  category: { value: "Security" },
  status: { value: "Active" },
  resourceId: `${SUB}/providers/Microsoft.Security/locations/x/alerts/${id}`,
  properties: { compromisedEntity: host, description: `Example activity on ${host}.` },
  ...over,
});

const NAMES = ["Odd sign-in", "Odd process", "Odd download", "Odd script"];
const HOSTS = ["vm-one", "vm-two"];
/** `n` alerts, each with its own id, spread over four names and two machines (eight pairs). */
const spread = (n: number, prefix = "") =>
  Array.from({ length: n }, (_, i) =>
    alert(`${prefix}${NAMES[i % NAMES.length]}`, HOSTS[Math.floor(i / NAMES.length) % HOSTS.length]),
  );

const small = (over: Partial<OutputBudgets> = {}): OutputBudgets => ({
  mediumPerRuleActor: 2,
  mediumMax: 100,
  aggregateGroupsMax: 100,
  coarseGroupsMax: 100,
  failedReadsPerActor: 10,
  superRows: 0,
  ...over,
});
const mappedOf = (records: Record<string, unknown>[]): MappedEvent[] =>
  parseCloudActivity("", { records, rowsOnly: true }).mapped ?? [];
const route = (records: Record<string, unknown>[], budgets: OutputBudgets) => {
  const b = createOutputBudget({ budgets });
  for (const m of mappedOf(records)) b.route(m, { rule: OP, actor: "", ip: "" });
  return b.finish();
};
const total = (rows: SiemEvent[]) => rows.reduce((n, e) => n + (e.count ?? 1), 0);
/** Records per "name on machine", read from the words of each row. */
const perPair = (rows: SiemEvent[]) => {
  const out: Record<string, number> = {};
  for (const e of rows) {
    const pair = /alert: (.*? on vm-\w+)/.exec(e.description)?.[1] ?? "mixed";
    out[pair] = (out[pair] ?? 0) + (e.count ?? 1);
  }
  return out;
};
const EVEN = Object.fromEntries(NAMES.flatMap((n) => HOSTS.map((h) => [`${n} on ${h}`, 5])));

describe("Defender for Cloud alerts past the row limits (#4154)", () => {
  it.each([
    ["the limit per alert name and machine", {}],
    ["the limit per import", { mediumMax: 3 }],
    ["the limit on detailed groups", { mediumMax: 0, aggregateGroupsMax: 0 }],
  ])("past %s, a row holds one alert name on one machine", (_name, over) => {
    const { individual, aggregates } = route(spread(40), small(over));
    const rows = [...individual, ...aggregates];
    expect(perPair(rows)).toEqual(EVEN);
    expect(aggregates).toHaveLength(8);
    for (const e of rows) expect(e.description).toContain(` on ${e.asset}`);
    for (const e of aggregates) {
      expect(e.description).toContain(`[aggregated: ${e.count} row(s), ${e.timestamp} → ${e.endTimestamp}`);
      expect(e.description).not.toContain("example:");
      expect(e.description).not.toContain("rule and actor");
    }
  });

  it("the limit counts per alert name and machine, so one noisy alert does not use up another's room", () => {
    const noisy = Array.from({ length: 10 }, () => alert("Odd process", "vm-one"));
    const { individual } = route([...noisy, alert("Odd process", "vm-two")], small());
    expect(perPair(individual)).toEqual({ "Odd process on vm-one": 2, "Odd process on vm-two": 1 });
  });

  it("the count of alerts past the limit is their own, not the one per rule and actor (#4210)", () => {
    const { aggregates, disclosure } = route(spread(40), small());
    expect(aggregates[0].description).toContain(`Medium budget per ${BUDGET_WORDS.alert} reached]`);
    expect(BUDGET_WORDS.alert).toBe("alert name and machine");
    expect(disclosure.alertsPastBudget).toBe(24);
    expect(disclosure.mediumOverflow.ruleActorBudget).toBe(0);
  });

  it("with no group left, a mixed row names no alert and no machine", () => {
    const budgets = small({ mediumMax: 0, aggregateGroupsMax: 0, coarseGroupsMax: 2 });
    const records = NAMES.flatMap((n) => [alert(n, "vm-one"), alert(n, "vm-one")]);
    const { aggregates } = route(records, budgets);
    expect(aggregates).toHaveLength(3);
    expect(total(aggregates)).toBe(8);
    const mixed = aggregates.filter((e) => !e.asset);
    expect(mixed).toHaveLength(1);
    expect(mixed[0].count).toBe(4);
    expect(mixed[0].endTimestamp).toBeTruthy();
    expect(mixed[0].description).toMatch(
      /^Defender for Cloud alerts of several names or machines \[aggregated: 4 row\(s\)/,
    );
    const stored = JSON.stringify({ ...mixed[0], sources: [] });
    for (const word of [...NAMES, ...HOSTS]) expect(stored).not.toContain(word);
  });

  it("the last row keeps the name when every record in it is the same alert on the same machine", () => {
    const budgets = small({ mediumMax: 0, aggregateGroupsMax: 0, coarseGroupsMax: 0 });
    const one = route([alert("Odd process", "vm-one"), alert("Odd process", "vm-one")], budgets).aggregates;
    expect(perPair(one)).toEqual({ "Odd process on vm-one": 2 });
    expect(one[0].asset).toBe("vm-one");
  });

  it("alerts and other operations never share the last row", () => {
    const budgets = small({ mediumMax: 0, aggregateGroupsMax: 0, coarseGroupsMax: 0 });
    const b = createOutputBudget({ budgets });
    for (const m of mappedOf(spread(4))) b.route(m, { rule: OP, actor: "", ip: "" });
    const other: MappedEvent = {
      timestamp: "2026-03-04T10:00:00Z",
      description: "Azure Example.Service/things/write by admin@example.com",
      severity: "Medium",
      mitre: [],
      aggKey: "azure|other",
    };
    b.route(other, { rule: "Example.Service/things/write", actor: "admin@example.com", ip: "" });
    const { aggregates } = b.finish();
    expect(aggregates.map((e) => e.count ?? 1).sort()).toEqual([1, 4]);
  });

  it("sample alerts stay one name and machine per row when the detailed groups are used up", () => {
    const records = spread(40, "[SAMPLE ALERT] ");
    const { aggregates } = route(records, small({ aggregateGroupsMax: 0 }));
    expect(aggregates).toHaveLength(8);
    for (const e of aggregates) {
      expect(e.severity).toBe("Low");
      expect(e.count).toBe(5);
      expect(e.description).toContain(` on ${e.asset}`);
    }
  });

  it("the records of one High alert are one row, another alert is another row", () => {
    const name = "Pass-the-ticket attack";
    const { individual, disclosure } = route(
      [
        alert(name, "vm-one", {}, "h-1"),
        alert(name, "vm-one", { status: { value: "Resolved" } }, "h-1"),
        alert(name, "vm-one", {}, "h-2"),
      ],
      small(),
    );
    expect(individual.map((e) => e.count ?? 1).sort()).toEqual([1, 2]);
    expect(individual.every((e) => e.severity === "High" && e.asset === "vm-one")).toBe(true);
    expect(disclosure.individual.high).toBe(3);
    expect(disclosure.alertUpdatesJoined).toBe(1);
  });

  it("other High rows stay one each", () => {
    const row = mappedOf([alert("Pass-the-ticket attack", "vm-one")])[0];
    const { alertSubject: _subject, ...plain } = row;
    const b = createOutputBudget({ budgets: small() });
    for (let i = 0; i < 3; i++) b.route({ ...plain }, { rule: "op", actor: "a", ip: "" });
    const { individual, disclosure } = b.finish();
    expect(individual).toHaveLength(3);
    expect(disclosure.alertUpdatesJoined).toBe(0);
  });

  it("links a joined High row to every source record", () => {
    const records = [0, 1].map(() => alert("Pass-the-ticket attack", "vm-one", {}, "h-9"));
    const identities = records.map((r, i) => ({
      key: `azure-activity|${r.eventDataId}`,
      payloadHash: `h${i}`,
    }));
    const { mapped } = parseCloudActivity("", {
      records,
      rowsOnly: true,
      recordGate: { verdicts: records.map(() => "new"), identities } as never,
    });
    const b = createOutputBudget({
      budgets: small(),
      provenance: { groupOf: (k) => k, onMember: () => undefined },
    });
    for (const m of mapped ?? []) b.route(m, { rule: OP, actor: "", ip: "" });
    const { individual } = b.finish();
    expect(individual).toHaveLength(1);
    expect(individual[0].sourceRecords?.count).toBe(2);
  });

  it("below the limits, a streamed file gives the alert rows a small file gives", () => {
    const records = [
      ...spread(12),
      alert("Pass-the-ticket attack", "vm-one", {}, "h-3"),
      alert("Pass-the-ticket attack", "vm-one", { status: { value: "Resolved" } }, "h-3"),
      alert("Odd process", "vm-one", {}, "m-1"),
      alert("Odd process", "vm-one", { status: { value: "Resolved" } }, "m-1"),
    ];
    const shape = (rows: SiemEvent[]) =>
      rows.map((e) => `${e.severity}|${e.asset}|${e.count ?? 1}|${e.timestamp}|${e.description}`).sort();
    const streamed = route(records, defaultBudgets(0));
    expect(streamed.aggregates).toHaveLength(0);
    expect(shape(streamed.individual)).toEqual(shape(parseCloudActivity(JSON.stringify(records)).events));
  });

  it("never stores the grouping value on an event", () => {
    const { individual, aggregates } = route(
      [...spread(40), ...spread(8, "[SAMPLE ALERT] "), alert("Pass-the-ticket attack", "vm-one")],
      small(),
    );
    for (const e of [...individual, ...aggregates]) expect(e).not.toHaveProperty("alertSubject");
  });
});
