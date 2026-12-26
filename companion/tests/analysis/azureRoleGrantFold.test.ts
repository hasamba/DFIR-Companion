import { describe, expect, it } from "vitest";
import { createOutputBudget, defaultBudgets } from "../../src/analysis/cloudOutputBudget.js";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { sigmaMatchRecordOf } from "../../src/analysis/sigmaMatchRecord.js";
import { planSigmaRegrade } from "../../src/analysis/sigmaRegrade.js";
import { reparseForRegrade, sigmaRuleMitreIndex } from "../../src/analysis/sigmaRegradeSources.js";
import type { MappedEvent, SiemEvent } from "../../src/analysis/siemImport.js";

// #4167 — Azure writes one role grant as a begin record, which names the role, and an end record,
// which says how it ended. One grant is one row, in every import path. Synthetic records only.

type Rec = Record<string, unknown>;

const SUB = "00000000-0000-0000-0000-000000000001";
const OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
const READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7";
const WRITE = "Microsoft.Authorization/roleAssignments/write";
const DELETE = "Microsoft.Authorization/roleAssignments/delete";
const ID_A = "aaaaaaaa-0000-4000-8000-00000000000a";
const ID_B = "bbbbbbbb-0000-4000-8000-00000000000b";
const ROLE = `Owner → principal-1 at subscription ${SUB}`;
const REASON = "The example client may not write role assignments.";
const FAILED_BODY = JSON.stringify({ error: { code: "ExampleDenied", message: REASON } });

const requestBody = (role = OWNER, id = ID_A) =>
  JSON.stringify({
    Id: id,
    Properties: {
      PrincipalId: "principal-1",
      RoleDefinitionId: `/subscriptions/${SUB}/providers/Microsoft.Authorization/roleDefinitions/${role}`,
      Scope: `/subscriptions/${SUB}`,
    },
  });
const assignment = (id: string) =>
  `/subscriptions/${SUB}/providers/Microsoft.Authorization/roleAssignments/${id}`;

interface Grant {
  id?: string;
  corr?: string;
  start?: string;
  end?: string;
  failed?: boolean;
  role?: string;
  bodyId?: string;
  over?: Rec;
}

/** The REST / `az monitor activity-log` shape. */
function rest(g: Grant = {}): Rec[] {
  const { id = ID_A, corr = "corr-1", start = "10:00:00.0", end = "10:00:02.0", failed = false } = g;
  const base = (time: string) => ({
    operationName: { value: WRITE },
    caller: "admin@example.test",
    resourceId: assignment(id),
    correlationId: corr,
    eventTimestamp: `2026-03-04T${time}Z`,
  });
  return [
    {
      ...base(start),
      eventName: { value: "BeginRequest" },
      status: { value: "Started" },
      httpRequest: { clientIpAddress: "203.0.113.9" },
      properties: { requestbody: requestBody(g.role, g.bodyId ?? id) },
      ...g.over,
    },
    {
      ...base(end),
      eventName: { value: "EndRequest" },
      status: { value: failed ? "Failed" : "Succeeded" },
      properties: failed
        ? { statusCode: "Forbidden", statusMessage: FAILED_BODY }
        : { statusCode: "Created" },
      ...g.over,
    },
  ];
}

/** The Log Analytics AzureActivity shape: ResourceId is empty and Properties is JSON text. */
function logAnalytics(g: Grant = {}): Rec[] {
  const { id = ID_A, corr = "corr-1", start = "10:00:00.0", end = "10:00:02.0", failed = false } = g;
  const base = (time: string) => ({
    TimeGenerated: `2026-03-04T${time}Z`,
    OperationNameValue: WRITE.toUpperCase(),
    Caller: "admin@example.test",
    CallerIpAddress: "203.0.113.9",
    CorrelationId: corr,
    ResourceId: "",
    ResourceGroup: "rg-example",
    _ResourceId: assignment(id).toLowerCase(),
    CategoryValue: "Administrative",
    Type: "AzureActivity",
  });
  return [
    {
      ...base(start),
      ActivityStatusValue: "Start",
      Properties: JSON.stringify({ requestbody: requestBody(g.role, g.bodyId ?? id) }),
      ...g.over,
    },
    {
      ...base(end),
      ActivityStatusValue: failed ? "Failure" : "Success",
      Properties: JSON.stringify(
        failed ? { statusCode: "Forbidden", statusMessage: FAILED_BODY } : { statusCode: "Created" },
      ),
      ...g.over,
    },
  ];
}

const { set } = loadBundledSigmaRuleSet();
const sigma = createSigmaImportGrader(set).snapshot()!;
type Sigma = typeof sigma | undefined;

const byTime = (rows: SiemEvent[]) => [...rows].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
const small = (records: Rec[], s?: Sigma) =>
  byTime(parseCloudActivity(JSON.stringify(records), { sigma: s }).events);
const budgetOf = (records: Rec[], s?: Sigma, change = (m: MappedEvent, _i: number) => m) => {
  const { mapped } = parseCloudActivity("", { records, rowsOnly: true, sigma: s });
  const budget = createOutputBudget({ budgets: defaultBudgets(0) });
  (mapped ?? []).forEach((m, i) => budget.route(change(m, i), { rule: "op", actor: "a", ip: "" }));
  return budget.finish();
};
const streamed = (records: Rec[], s?: Sigma) => byTime(budgetOf(records, s).individual);

const NOTE = "[Azure role grant:";
const count = (text: string | undefined, part: string) => (text ?? "").split(part).length - 1;

describe.each([
  ["REST, small import", rest, small],
  ["REST, streamed import", rest, streamed],
  ["Log Analytics, small import", logAnalytics, small],
  ["Log Analytics, streamed import", logAnalytics, streamed],
])("one row per Azure role grant: %s", (_name, grant, run) => {
  it.each([
    ["oldest first", (r: Rec[]) => r],
    ["newest first", (r: Rec[]) => [...r].reverse()],
  ])("names the role and the result, %s", (_order, sort) => {
    const [e, ...others] = run(sort(grant()));
    expect(others).toHaveLength(0);
    expect(e.severity).toBe("High");
    expect(e.count).toBeUndefined();
    expect(e.timestamp).toContain("10:00:00");
    expect(e.endTimestamp).toContain("10:00:02");
    expect(e.description).toContain(`from 203.0.113.9: ${ROLE}`);
    expect(e.description).toContain(`${NOTE} Succeeded, took 2 s]`);
    expect(e.canonical?.event.outcome).toBe("success");
    expect(e.message).toContain("Role: Owner");
    expect(e.message).toContain("HTTP status: Created");
    expect(count(e.message, "Assignment id:")).toBe(1);
    expect(e.message).not.toContain("The request body is");
  });

  it("a refused grant reads as attempted, with the reason", () => {
    const [e, ...others] = run(grant({ failed: true }));
    expect(others).toHaveLength(0);
    expect(e.severity).toBe("High");
    expect(e.description).toContain(ROLE);
    expect(e.description).toContain(`${NOTE} attempted, Failed, took 2 s — ${REASON}]`);
    expect(count(e.description, REASON)).toBe(1);
    expect(e.canonical?.event.outcome).toBe("failure");
    expect(e.message).toContain("HTTP status: Forbidden");
  });

  it("two grants in the same second stay two rows, each with its own result", () => {
    const twoIds = run([...grant(), ...grant({ id: ID_B, role: READER, failed: true })]);
    expect(twoIds).toHaveLength(2);
    expect(twoIds.find((e) => e.description.includes("Owner →"))?.description).toContain("Succeeded, took");
    expect(twoIds.find((e) => e.description.includes("Reader →"))?.description).toContain(
      "attempted, Failed",
    );

    const twoCalls = run([...grant(), ...grant({ corr: "corr-2", failed: true })]);
    expect(twoCalls.map((e) => e.canonical?.event.outcome).sort()).toEqual(["failure", "success"]);
  });

  it("a repeat under the same ids is a second row", () => {
    const rows = run([...grant(), ...grant({ start: "11:00:00.0", end: "11:00:05.0", failed: true })]);
    expect(rows).toHaveLength(2);
    expect(rows[0].description).toContain("Succeeded, took 2 s]");
    expect(rows[1].description).toContain("attempted, Failed, took 5 s");
  });

  it("overlapping grants under the same ids are not joined", () => {
    const [a, doneA] = grant({ end: "10:00:09.0" });
    const [b, doneB] = grant({ start: "10:00:01.0", end: "10:00:05.0", failed: true });
    for (const e of run([a, b, doneB, doneA])) expect(e.description).not.toContain(NOTE);
  });

  it("a record that does not say which grant it is stays apart", () => {
    const noCall = { correlationId: undefined, CorrelationId: undefined };
    const noId = { resourceId: `/subscriptions/${SUB}`, _ResourceId: `/subscriptions/${SUB}` };
    for (const over of [noCall, noId]) {
      const rows = run(grant({ over }));
      expect(rows).toHaveLength(2);
      for (const e of rows) expect(e.description).not.toContain(NOTE);
    }
  });

  it("the assignment id in the request body does not decide which grant it is", () => {
    expect(run(grant({ bodyId: ID_B }))).toHaveLength(1);
    expect(run([...grant(), ...grant({ id: ID_B, bodyId: ID_A })])).toHaveLength(2);
  });

  it("says when the result or the start is not in the file", () => {
    const [begin, end] = grant({ failed: true });
    const [started] = run([begin]);
    expect(started.description).toContain(`${NOTE} Started, no result in this file]`);
    expect(started.canonical?.event.outcome).toBe("unknown");
    const [ended] = run([end]);
    expect(ended.description).toContain(`${NOTE} attempted, Failed, its start is not in this file]`);
    expect(count(ended.description, REASON)).toBe(1); // its own text has the reason
  });
});

describe("what the row of a role grant keeps", () => {
  it.each([
    ["REST", rest],
    ["Log Analytics", logAnalytics],
  ])("the rule matches of both records: %s", (_shape, grant) => {
    const each = parseCloudActivity("", { records: grant(), rowsOnly: true, sigma }).mapped!;
    const ids = new Set(each.flatMap((m) => sigmaMatchRecordOf(m) ?? []).map((m) => m.id));
    expect(ids.size).toBeGreaterThan(0);
    for (const run of [small, streamed]) {
      const [e, ...others] = run(grant(), sigma);
      expect(others).toHaveLength(0);
      expect(e.message).toContain("Sigma rule: Role Assignment Created [");
      expect(new Set(sigmaMatchRecordOf(e)?.map((m) => m.id))).toEqual(ids);
      for (const m of each) for (const t of m.mitre) expect(e.mitreTechniques).toContain(t);
    }
  });

  it("an end record that a rule raised keeps its words and grade, and the note names the role", () => {
    const [e, ...others] = budgetOf(rest({ failed: true }), undefined, (m, i) =>
      i === 1 ? { ...m, severity: "Critical", description: `raised — reason: ${REASON} [Failed]` } : m,
    ).individual;
    expect(others).toHaveLength(0);
    expect(e.severity).toBe("Critical");
    expect(e.description).toBe(
      `raised — reason: ${REASON} [Failed] ${NOTE} ${ROLE}, attempted, Failed, took 2 s, started from 203.0.113.9]`,
    );
  });

  it("a rule that graded one record leaves no 'not graded' line on the row", () => {
    const [e] = budgetOf(rest(), undefined, (m, i) => ({
      ...m,
      message: i ? "Sigma rule: B [b] — level high" : "Role: Owner\nSigma note: not graded — a label",
      canonical: {
        ...m.canonical!,
        producer: {
          ...m.canonical!.producer,
          sigmaMatches: [{ id: i ? "b" : "a", title: "T", level: "high", cves: [], graded: i === 1 }],
        },
      },
    })).individual;
    expect(e.message).toBe("Role: Owner\nSigma rule: B [b] — level high");
  });

  it.each([
    ["REST", rest],
    ["Log Analytics", logAnalytics],
  ])("a re-grade with the same rules changes nothing: %s", (_shape, grant) => {
    const records = [...grant(), ...grant({ id: ID_B, role: READER, failed: true })];
    for (const list of [records, [...records].reverse()]) {
      const text = JSON.stringify(list);
      const rows = parseCloudActivity(text, { sigma }).events.map((e, i) => ({
        ...e,
        id: `a1e${i + 1}`,
        relatedFindingIds: [],
        sourceScreenshots: ["0001_activity.json"],
      }));
      expect(rows).toHaveLength(2);
      const plan = planSigmaRegrade({
        files: [
          {
            file: "0001_activity.json",
            importer: "azure-activity",
            rows: new Map(rows.map((e) => [e.id, { forensic: e }])),
            reparsed: reparseForRegrade("azure-activity", text, sigma),
          },
        ],
        token: sigma.token,
        gate: "Low",
        ruleMitre: sigmaRuleMitreIndex(set),
      });
      expect(plan.unmatched).toEqual([]);
      expect(plan.rows.map((r) => r.kind)).toEqual(["unchanged", "unchanged"]);
      expect(plan.counts.notKept).toBe(0); // #4218: the end record of each grant is on its row
    }
  });

  it.each([
    ["REST", rest],
    ["Log Analytics", logAnalytics],
  ])("grants that were not joined are all kept rows: %s", (_shape, grant) => {
    const [a, doneA] = grant({ end: "10:00:09.0" });
    const [b, doneB] = grant({ start: "10:00:01.0", end: "10:00:05.0", failed: true });
    const text = JSON.stringify([a, b, doneB, doneA]);
    const rows = parseCloudActivity(text, { sigma }).events.map((e, i) => ({
      ...e,
      id: `a1e${i + 1}`,
      relatedFindingIds: [],
      sourceScreenshots: ["0001_activity.json"],
    }));
    const plan = planSigmaRegrade({
      files: [
        {
          file: "0001_activity.json",
          importer: "azure-activity",
          rows: new Map(rows.map((e) => [e.id, { forensic: e }])),
          reparsed: reparseForRegrade("azure-activity", text, sigma),
        },
      ],
      token: sigma.token,
      gate: "Low",
      ruleMitre: sigmaRuleMitreIndex(set),
    });
    for (const e of rows) expect(e.description).not.toContain(NOTE);
    expect(plan.unmatched).toEqual([]);
    expect(plan.counts.notKept).toBe(0);
  });

  it("counts every record as kept", () => {
    expect(parseCloudActivity(JSON.stringify(rest())).dropped).toBe(0);
    expect(budgetOf(rest()).disclosure.callStagesJoined).toBe(1);
  });
});

describe("other operations are not joined", () => {
  it.each([DELETE, "Microsoft.Insights/diagnosticSettings/write"])("%s", (operation) => {
    const rows = budgetOf(rest({ over: { operationName: { value: operation } } }));
    expect(rows.disclosure.callStagesJoined).toBe(0);
    for (const e of [...rows.individual, ...rows.aggregates]) expect(e.description).not.toContain(NOTE);
  });
});
