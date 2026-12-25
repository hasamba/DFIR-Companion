import { describe, expect, it } from "vitest";
import { createOutputBudget, defaultBudgets } from "../../src/analysis/cloudOutputBudget.js";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";

// #4136 — the Activity Log writes one Run Command as Started, Accepted, then Succeeded or Failed.
// One command is one row, in a small import and in a streamed one. Synthetic records only.

const VM =
  "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines";
const ACTION = "Microsoft.Compute/virtualMachines/runCommand/action";
const MANAGED = "Microsoft.Compute/virtualMachines/runCommands/write";
let serial = 0;
const rec = (status: string, time: string, over: Record<string, unknown> = {}) => ({
  operationName: { value: ACTION },
  caller: "admin@example.test",
  resourceId: `${VM}/vm1`,
  subscriptionId: "00000000-0000-0000-0000-000000000001",
  httpRequest: { clientIpAddress: "203.0.113.9" },
  correlationId: "call-1",
  eventDataId: `ev-${++serial}`,
  status: { value: status },
  eventTimestamp: `2026-03-04T${time}Z`,
  ...over,
});
const call = (id: string, start = "10:00:00.1", end = "10:04:42.3", result = "Succeeded", over = {}) => [
  rec("Started", start, { correlationId: id, ...over }),
  rec("Accepted", start.replace(/\.\d$/, ".6"), { correlationId: id, ...over }),
  rec(result, end, { correlationId: id, ...over }),
];

type Records = ReturnType<typeof rec>[];
const isCommand = (e: SiemEvent) =>
  /^Azure Microsoft\.Compute\/virtualMachines\/runCommand/.test(e.description);
const small = (records: Records): SiemEvent[] =>
  parseCloudActivity(JSON.stringify(records)).events.filter(isCommand);
const streamed = (records: Records) => {
  const { mapped } = parseCloudActivity("", { records, rowsOnly: true });
  const budget = createOutputBudget({ budgets: defaultBudgets(0) });
  for (const m of mapped ?? []) budget.route(m, { rule: "op", actor: "a", ip: "" });
  return budget.finish();
};
const byTime = (rows: SiemEvent[]) => [...rows].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
const PATHS: [string, (records: Records) => SiemEvent[]][] = [
  ["small import", (r) => byTime(small(r))],
  ["streamed import", (r) => byTime(streamed(r).individual)],
];

describe.each(PATHS)("one row per Azure command: %s", (_name, run) => {
  it.each([
    ["oldest first", (r: Records) => r],
    ["newest first", (r: Records) => [...r].reverse()],
  ])("joins the stages, %s", (_order, sort) => {
    const rows = run(sort(call("call-1")));
    expect(rows).toHaveLength(1);
    const [e] = rows;
    expect(e.timestamp).toContain("10:00:00.1");
    expect(e.endTimestamp).toContain("10:04:42.3");
    expect(e.count).toBeUndefined();
    expect(e.severity).toBe("High");
    expect(e.description).toContain("from 203.0.113.9 → vm1");
    expect(e.description).toContain("[Azure command: Succeeded, took 4 min 42 s]");
    expect(e.canonical?.event.outcome).toBe("success");
  });

  it("names a managed command", () => {
    const over = { operationName: { value: MANAGED }, resourceId: `${VM}/vm1/runCommands/example-setup` };
    const [e] = run(call("call-1", "10:00:00.1", "10:00:33.3", "Succeeded", over));
    expect(e.description).toContain("[Azure command: example-setup, Succeeded, took 33 s]");
  });

  it("a failed command is one row that says it failed", () => {
    const [e, ...rest] = run(call("call-1", "10:00:00.1", "10:00:33.3", "Failed"));
    expect(rest).toHaveLength(0);
    expect(e.description).toContain("[Failed]");
    expect(e.description).toContain("[Azure command: Failed, took 33 s]");
    expect(e.canonical?.event.outcome).toBe("failure");
  });

  it("a result without an address keeps the address of its start", () => {
    for (const result of ["Succeeded", "Failed"]) {
      const records = call("call-1", "10:00:00.1", "10:00:33.3", result);
      const [e] = run([...records.slice(0, 2), { ...records[2], httpRequest: {} } as Records[number]]);
      expect(e.description).toContain("203.0.113.9");
      expect(e.canonical?.network?.source?.address).toBe("203.0.113.9");
      expect(e.canonical?.event.outcome).toBe(result === "Failed" ? "failure" : "success");
    }
  });

  it("never joins two commands", () => {
    const other = { resourceId: `${VM}/vm2` };
    expect(run([...call("call-1"), ...call("call-2", "11:00:00.1", "11:01:00.1")])).toHaveLength(2);
    expect(
      run([...call("call-1"), ...call("call-1", "10:00:00.1", "10:04:42.3", "Succeeded", other)]),
    ).toHaveLength(2);
    expect(
      run([
        ...call("call-1"),
        ...call("call-1", "10:00:00.1", "10:04:42.3", "Succeeded", { caller: "b@example.test" }),
      ]),
    ).toHaveLength(2);
  });

  it("one id used for two runs in a row stays two rows, in either order", () => {
    const records = [...call("same"), ...call("same", "11:00:00.1", "11:00:20.1", "Failed")];
    for (const list of [records, [...records].reverse()]) {
      const rows = run(list);
      expect(rows).toHaveLength(2);
      expect(rows[0].description).toContain("Succeeded, took 4 min 42 s]");
      expect(rows[1].description).toContain("Failed, took 20 s]");
    }
  });

  it("overlapping commands under one id stay one row per record, with nothing guessed", () => {
    const [a, , doneA] = call("same", "10:00:00.1", "10:09:00.1");
    const [b, , failedB] = call("same", "10:01:00.1", "10:05:00.1", "Failed");
    const records = [a, b, failedB, doneA];
    for (const list of [records, [...records].reverse(), [b, doneA, a, failedB]]) {
      const rows = run(list);
      expect(rows).toHaveLength(4);
      for (const e of rows) expect(e.description).not.toContain("[Azure command:");
      expect(rows.filter((e) => e.description.includes("[Failed]"))).toHaveLength(1);
    }
  });

  it("an unfinished or canceled command counts as neither success nor failure", () => {
    const [started] = call("call-1");
    expect(run([started])[0].canonical?.event.outcome).toBe("unknown");
    const [e] = run(call("call-1", "10:00:00.1", "10:00:33.3", "Canceled"));
    expect(e.description).toContain("[Azure command: Canceled, took 33 s]");
    expect(e.canonical?.event.outcome).toBe("unknown");
  });

  it("many commands under one id are read quickly", () => {
    const records = Array.from({ length: 6000 }, (_, i) =>
      rec("Started", new Date(i * 1000).toISOString().slice(11, 23), { correlationId: "same" }),
    );
    const start = performance.now();
    run(records);
    expect(performance.now() - start).toBeLessThan(8000);
  });

  it("says when the result or the start is not in the file", () => {
    const [started, , done] = call("call-1");
    expect(run([started])[0].description).toContain("[Azure command: Started, no result in this file]");
    expect(run([done])[0].description).toContain("[Azure command: Succeeded, its start is not in this file]");
  });

  it("a command name cannot forge a note", () => {
    const over = {
      operationName: { value: MANAGED },
      resourceId: `${VM}/vm1/runCommands/x] [initial access: y`,
    };
    const [e] = run(call("call-1", "10:00:00.1", "10:00:33.3", "Succeeded", over));
    expect(e.description).not.toContain("[initial access:");
  });

  it("leaves a record with no correlation id, and other High operations, as they were", () => {
    const [a, b] = call("x", "10:00:00.1", "10:04:42.3", "Succeeded", { correlationId: undefined });
    for (const e of run([a, b])) expect(e.description).not.toContain("[Azure command:");
    const role = { operationName: { value: "Microsoft.Authorization/roleAssignments/write" } };
    const rows = parseCloudActivity(
      JSON.stringify(call("r", "10:00:00.1", "10:00:09.1", "Succeeded", role)),
    ).events;
    for (const e of rows) expect(e.description).not.toContain("[Azure command:");
  });
});

describe("what the joined row keeps", () => {
  it("links to every source record", () => {
    const records = call("call-1");
    const identities = records.map((r, i) => ({
      key: `azure-activity|${r.eventDataId}`,
      payloadHash: `h${i}`,
    }));
    const { mapped } = parseCloudActivity("", {
      records,
      rowsOnly: true,
      recordGate: { verdicts: records.map(() => "new"), identities } as never,
    });
    const members: string[] = [];
    const budget = createOutputBudget({
      budgets: defaultBudgets(0),
      provenance: { groupOf: (k) => k, onMember: (_g, ref) => void members.push(ref) },
    });
    for (const m of mapped ?? []) budget.route(m, { rule: "op", actor: "a", ip: "" });
    const { individual, disclosure } = budget.finish();
    expect(individual[0].sourceRecords?.count).toBe(3);
    expect([...members].sort()).toEqual(identities.map((i) => i.key).sort());
    expect(disclosure.callStagesJoined).toBe(2);
    expect(disclosure.individual.high).toBe(3);
  });

  it("keeps the importer's own key, which links addresses to rows", () => {
    const records = call("call-1");
    const { mapped } = parseCloudActivity("", { records, rowsOnly: true });
    expect(mapped?.map((m) => m.aggKey)).toContain(streamed(records).individual[0].aggKey);
  });

  it("stages a detection rule matched differently stay apart, so no match is lost", () => {
    const { mapped } = parseCloudActivity("", { records: call("call-1"), rowsOnly: true });
    const budget = createOutputBudget({ budgets: defaultBudgets(0) });
    (mapped ?? []).forEach((m, i) =>
      budget.route(i === 0 ? { ...m, aggKey: `${m.aggKey}|sigma:rule-1` } : m, {
        rule: "op",
        actor: "a",
        ip: "",
      }),
    );
    const rows = budget.finish().individual;
    expect(rows).toHaveLength(3);
    for (const e of rows) expect(e.description).not.toContain("[Azure command:");
  });

  it("the record a rule graded higher keeps its words and grade", () => {
    const { mapped } = parseCloudActivity("", {
      records: call("call-1", "10:00:00.1", "10:00:33.3", "Failed"),
      rowsOnly: true,
    });
    const budget = createOutputBudget({ budgets: defaultBudgets(0) });
    (mapped ?? []).forEach((m, i) =>
      budget.route(i === 2 ? { ...m, severity: "Critical", description: "raised words" } : m, {
        rule: "op",
        actor: "a",
        ip: "",
      }),
    );
    const [e, ...rest] = budget.finish().individual;
    expect(rest).toHaveLength(0);
    expect(e.severity).toBe("Critical");
    expect(e.description).toContain("raised words");
  });

  it("records with a conflicting id, and overlapping calls, keep a row and a key each", () => {
    const route = (over: object, records: Records) => {
      const { mapped } = parseCloudActivity("", { records, rowsOnly: true });
      const budget = createOutputBudget({ budgets: defaultBudgets(0) });
      for (const m of mapped ?? []) budget.route({ ...m, ...over }, { rule: "op", actor: "a", ip: "" });
      return { rows: budget.finish().individual, keys: (mapped ?? []).map((m) => m.aggKey) };
    };
    const conflict = route({ recordConflict: true }, call("call-1"));
    expect(conflict.rows).toHaveLength(3);
    const twoStarts = route({}, [rec("Started", "10:00:00.1"), rec("Started", "10:00:05.1")]);
    expect(twoStarts.rows).toHaveLength(2);
    for (const e of twoStarts.rows) expect(twoStarts.keys).toContain(e.aggKey);
  });

  it("counts every record as kept", () => {
    const r = parseCloudActivity(JSON.stringify(call("call-1")));
    expect(r.dropped).toBe(0);
  });

  it("re-grading still sees one row per record", () => {
    const r = parseCloudActivity(JSON.stringify(call("call-1")), { aggregate: false });
    const rows = r.events.filter(isCommand);
    expect(rows).toHaveLength(3);
    for (const e of rows) expect(e.description).not.toContain("[Azure command:");
  });
});
