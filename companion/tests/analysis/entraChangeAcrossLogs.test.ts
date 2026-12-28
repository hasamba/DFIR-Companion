import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { backfillHighSeverityFindings } from "../../src/analysis/highSeverityFindings.js";
import { singleReadings } from "../../src/analysis/entraChangeIdentity.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { cloudOperationKey } from "../../src/analysis/synthSelectOperation.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  TWIN_TENANT,
  twinAction,
  twinCredential,
  twinGrant,
  twinSignIn,
  type Twin,
} from "../helpers/entraTwinRecords.js";

// One Entra directory change is written to two logs: the Entra audit log (Graph `directoryAudits`,
// request id in `correlationId`) and the Microsoft 365 unified audit log (`InterSystemsId`). A case
// that holds both shows one row with two sources; an unclear identity keeps two rows (#4166).
const TENANT = "11111111-aaaa-4aaa-8aaa-000000000001";
const ADMIN = "22222222-bbbb-4bbb-8bbb-000000000001";
const SP_A = "33333333-cccc-4ccc-8ccc-00000000000a";
const SP_B = "33333333-cccc-4ccc-8ccc-00000000000b";
const REQ = (n: number): string => `44444444-dddd-4ddd-8ddd-${String(n).padStart(12, "0")}`;
const T0 = "2026-04-02T10:00:00";
const T1 = "2026-04-02T10:00:01";
const IP = "203.0.113.40";

interface Change {
  req: string;
  /** Second-precision UTC time, no zone: the unified log writes it so. */
  at: string;
  sp?: string;
  /** Names of the passwords this change adds; two names give two rows from one record. */
  keys?: string[];
  result?: "success" | "failure";
  op?: string;
}

const OP = "Add service principal credentials";
const key = (name: string): string =>
  `[KeyIdentifier=key-${name},KeyType=Password,KeyUsage=Verify,DisplayName=${name}]`;
const keysJson = (c: Change): string => JSON.stringify((c.keys ?? ["deploy"]).map(key));

/** The Entra audit log's record of `c`: fractional seconds, `success`, the address, no tenant. */
const entra = (c: Change) => ({
  id: `Directory_${c.req}_${c.at}`,
  category: "ApplicationManagement",
  correlationId: c.req,
  result: c.result ?? "success",
  activityDisplayName: c.op ?? OP,
  activityDateTime: `${c.at}.4310000Z`,
  loggedByService: "Core Directory",
  initiatedBy: { user: { id: ADMIN, userPrincipalName: "admin@example.com", ipAddress: IP } },
  targetResources: [
    {
      id: c.sp ?? SP_A,
      displayName: "Example Sync",
      type: "ServicePrincipal",
      modifiedProperties: [{ displayName: "KeyDescription", oldValue: "[]", newValue: keysJson(c) }],
    },
  ],
});

/** The unified audit log's record of `c`: whole seconds, `Success`, a trailing period, the tenant. */
const unified = (c: Change) => ({
  CreationTime: c.at,
  Id: `55555555-eeee-4eee-8eee-${c.req.slice(-12)}`,
  Operation: `${c.op ?? OP}.`,
  OrganizationId: TENANT,
  RecordType: 8,
  ResultStatus: c.result === "failure" ? "Failure" : "Success",
  UserType: 0,
  Version: 1,
  Workload: "AzureActiveDirectory",
  UserId: "admin@example.com",
  InterSystemsId: c.req,
  Actor: [
    { ID: "admin@example.com", Type: 5 },
    { ID: `User_${ADMIN}`, Type: 2 },
    { ID: ADMIN, Type: 2 },
    { ID: "User", Type: 2 },
  ],
  Target: [
    { ID: `ServicePrincipal_${c.sp ?? SP_A}`, Type: 2 },
    { ID: c.sp ?? SP_A, Type: 2 },
    { ID: "ServicePrincipal", Type: 2 },
    { ID: "Example Sync", Type: 1 },
  ],
  ModifiedProperties: [{ Name: "KeyDescription", OldValue: "[]", NewValue: keysJson(c) }],
});

let upload = 0;
/** The change rows (no summary) one upload of `records` gives. */
function rows(records: object[]): ForensicEvent[] {
  upload++;
  return parseM365Audit(JSON.stringify(records))
    .events.filter((e) => !e.description.startsWith("Entra privilege path"))
    .map((e, i) => ({
      ...e,
      id: `u${upload}e${i}`,
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));
}
const BOTH = ["Entra ID", "Microsoft 365"];
const sourcesOf = (e: ForensicEvent): string[] => [...(e.sources ?? [])].sort();

describe("one Entra change in both logs (#4166)", () => {
  it("is one row with two sources, both record ids, the tenant and the address", () => {
    const c = { req: REQ(1), at: T0 };
    const out = correlateEvents([...rows([entra(c)]), ...rows([unified(c)])]);
    expect(out).toHaveLength(1);
    expect(sourcesOf(out[0])).toEqual(BOTH);
    expect(out[0].description).toContain(IP);
    expect(out[0].canonical?.cloud?.tenant).toBe(TENANT);
    expect(out[0].canonical?.evidence.rawRecords.map((r) => r.recordId).sort()).toEqual(
      [entra(c).id, unified(c).Id].sort(),
    );
  });

  it("two changes 1 second apart stay two rows, in either import order and on a second pass", () => {
    const changes = [
      { req: REQ(1), at: T0, keys: ["one"] },
      { req: REQ(2), at: T1, keys: ["two"] },
    ];
    const a = rows(changes.map(entra));
    const b = rows(changes.map(unified));
    for (const input of [
      [...a, ...b],
      [...b, ...a],
    ]) {
      const out = correlateEvents(input);
      expect(out).toHaveLength(2);
      expect(out.map(sourcesOf)).toEqual([BOTH, BOTH]);
      expect(correlateEvents(out)).toEqual(out);
    }
  });

  it("merges a failed change and a record that adds two credentials, row by row", () => {
    const failed = { req: REQ(3), at: T0, result: "failure" as const };
    const pair = { req: REQ(4), at: T1, keys: ["one", "two"] };
    const out = correlateEvents([...rows([failed, pair].map(entra)), ...rows([failed, pair].map(unified))]);
    expect(out).toHaveLength(3);
    expect(out.map(sourcesOf)).toEqual([BOTH, BOTH, BOTH]);
    for (const name of ["one", "two"])
      expect(out.filter((e) => e.description.includes(`"${name}"`))).toHaveLength(1);
  });

  it("merges the two copies when one file holds both", () => {
    const c = { req: REQ(1), at: T0 };
    const out = correlateEvents(rows([entra(c), unified(c)]));
    expect(out).toHaveLength(1);
    expect(sourcesOf(out[0])).toEqual(BOTH);
  });
});

describe("an unclear identity keeps two rows (#4166)", () => {
  const c = { req: REQ(1), at: T0 };
  const EMPTY = "00000000-0000-0000-0000-000000000000";
  it.each<[string, object, object]>([
    ["another request id", entra(c), unified({ ...c, req: REQ(2) })],
    ["another target", entra(c), unified({ ...c, sp: SP_B })],
    ["another outcome", entra(c), unified({ ...c, result: "failure" })],
    ["another operation", entra(c), unified({ ...c, op: "Update service principal" })],
    ["no request id", { ...entra(c), correlationId: "" }, { ...unified(c), InterSystemsId: "" }],
    ["an all-zero request id", entra({ ...c, req: EMPTY }), unified({ ...c, req: EMPTY })],
    ["no known outcome", { ...entra(c), result: "" }, { ...unified(c), ResultStatus: "" }],
    ["the same ids 5 seconds apart", entra(c), unified({ ...c, at: "2026-04-02T10:00:05" })],
  ])("%s", (_name, one, two) => {
    expect(correlateEvents([...rows([one]), ...rows([two])])).toHaveLength(2);
  });

  it("one id on two different rows of one log pairs with neither", () => {
    const first = { req: REQ(1), at: T0, keys: ["one"] };
    const second = { req: REQ(1), at: T1, keys: ["two"] };
    const out = correlateEvents([...rows([entra(first), entra(second)]), ...rows([unified(first)])]);
    expect(out).toHaveLength(3);
    expect(out.every((e) => e.sources?.length === 1)).toBe(true);
  });
});

describe("counted rows (#4166)", () => {
  const repeat = (n: number, at: string): Change => ({ req: REQ(n), at });

  it("merge when both logs hold exactly the same changes, and keep the count", () => {
    const set = [repeat(1, T0), repeat(2, "2026-04-02T11:00:00")];
    const out = correlateEvents([...rows(set.map(entra)), ...rows([...set].reverse().map(unified))]);
    expect(out).toHaveLength(1);
    expect(sourcesOf(out[0])).toEqual(BOTH);
    expect(out[0].count).toBe(2);
  });

  it("stay apart when one log holds a change the other does not", () => {
    const set = [repeat(1, T0), repeat(2, "2026-04-02T11:00:00")];
    const more = [...set, repeat(3, "2026-04-02T12:00:00")];
    const out = correlateEvents([...rows(set.map(entra)), ...rows(more.map(unified))]);
    expect(out.map((e) => e.count).sort()).toEqual([2, 3]);
  });

  it("carry no identity when one of their changes has none", () => {
    const [counted] = rows([entra(repeat(1, T0)), { ...entra(repeat(2, T1)), correlationId: "" }]);
    expect(counted.count).toBe(2);
    expect(counted.sourceRecordId).toBeUndefined();
  });
});

async function importAll(files: string[]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-entra-both-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  let state;
  for (const [i, text] of files.entries())
    state = await pipeline.importM365("c1", text, {
      label: `file${i}.json`,
      idPrefix: `m${i}`,
      importedAt: "2026-04-03T00:00:00Z",
    });
  if (!state) throw new Error("no file was imported");
  return state;
}

describe("through the import pipeline (#4166)", () => {
  const changes = [
    { req: REQ(1), at: T0, keys: ["one"] },
    { req: REQ(2), at: T1, keys: ["two"] },
  ];
  const ENTRA = JSON.stringify(changes.map(entra));
  const UNIFIED = JSON.stringify(changes.map(unified));
  const OTHER = JSON.stringify(
    Array.from({ length: 40 }, (_, i) =>
      entra({
        req: REQ(100 + i),
        at: `2026-04-01T08:${String(i).padStart(2, "0")}:00`,
        keys: [`other-${i}`],
      }),
    ),
  );

  const changeRows = (events: readonly ForensicEvent[]): ForensicEvent[] =>
    events.filter((e) => /"(one|two)"/.test(e.description) && !e.description.startsWith("Entra privilege"));

  it.each<[string, string[]]>([
    ["Entra audit log first", [ENTRA, UNIFIED]],
    ["unified log first", [UNIFIED, ENTRA]],
    ["both imported twice", [ENTRA, UNIFIED, ENTRA, UNIFIED]],
    ["a case that already has rows", [OTHER, UNIFIED, ENTRA]],
  ])("%s: two changes are two rows with two sources", async (_name, files) => {
    const out = changeRows((await importAll(files)).forensicTimeline);
    expect(out).toHaveLength(2);
    expect(out.map(sourcesOf)).toEqual([BOTH, BOTH]);
  });

  it("the automatic finding does not call one change in two logs two tools", async () => {
    const both = await importAll([ENTRA, UNIFIED]);
    const state = {
      ...both,
      findings: [],
      forensicTimeline: changeRows(both.forensicTimeline).map((e) => ({ ...e, relatedFindingIds: [] })),
    };
    expect(state.forensicTimeline.map((e) => e.severity)).toEqual(["High", "High"]);
    const eligible = new Set(state.forensicTimeline.map((e) => e.id));
    const { findings } = backfillHighSeverityFindings(state, eligible, "2026-04-03T00:00:00Z");
    expect(findings.length).toBeGreaterThan(0);
    for (const f of findings) expect(f.confidenceReason).not.toMatch(/distinct tools/);
  });
});

// #4180: the summary row of one application, when the case holds both logs.
const graphOf = (twins: Twin[]) => twins.map((t) => t.entra);
const ualOf = (twins: Twin[]) => twins.map((t) => t.unified);
const isPath = (e: { description: string }): boolean => e.description.startsWith("Entra privilege path");
/** The privilege-path summary rows one upload of `records` gives. */
function paths(records: object[]): ForensicEvent[] {
  upload++;
  return parseM365Audit(JSON.stringify(records))
    .events.filter(isPath)
    .map((e, i) => ({ ...e, id: `p${upload}e${i}`, relatedFindingIds: [], sourceScreenshots: [] }));
}
const PATH = [twinCredential(), twinGrant(), twinAction()];
const orders = (a: ForensicEvent[], b: ForensicEvent[]) => [
  [...a, ...b],
  [...b, ...a],
];
const times = (text: string, part: string): number => text.split(part).length - 1;

describe("the privilege path of one application in two imports (#4180)", () => {
  it("is one summary with two sources, in either order and on a second pass", () => {
    for (const input of orders(paths(graphOf(PATH)), paths(ualOf(PATH)))) {
      expect(input).toHaveLength(2);
      const out = correlateEvents(input);
      expect(out).toHaveLength(1);
      expect(sourcesOf(out[0])).toEqual(BOTH);
      expect(out[0].severity).toBe("Medium");
      expect(out[0].canonical?.cloud?.tenant).toBe(TWIN_TENANT);
      expect(correlateEvents(out)).toEqual(out);
    }
  });

  it("keeps the evidence pointers of both logs, with their record ids", () => {
    const [out] = correlateEvents([...paths(graphOf(PATH)), ...paths(ualOf(PATH))]);
    const raw = out.canonical?.evidence.rawRecords ?? [];
    expect(raw).toHaveLength(6);
    expect(raw.filter((r) => r.source === "entra-export").map((r) => r.recordId)).toEqual(
      PATH.map((t) => t.entra.id),
    );
    expect(raw.filter((r) => r.source === "m365-ual").map((r) => r.recordId)).toEqual(
      PATH.map((t) => t.unified.Id),
    );
  });

  it("is one High row with all four stages when only the Entra log has the sign-in", () => {
    const withSignIn = [...graphOf(PATH), twinSignIn()];
    for (const input of orders(paths(withSignIn), paths(ualOf(PATH)))) {
      const out = correlateEvents(input);
      expect(out).toHaveLength(1);
      expect(sourcesOf(out[0])).toEqual(BOTH);
      expect(out[0].severity).toBe("High");
      expect(out[0].description).toContain("all four stages in order]");
      expect(out[0].canonical?.entra?.stages).toBe(4);
    }
  });

  it("is one row when the unified log came with the sign-ins", () => {
    const out = correlateEvents([...paths([...ualOf(PATH), twinSignIn()]), ...paths(graphOf(PATH))]);
    expect(out).toHaveLength(1);
    expect(sourcesOf(out[0])).toEqual(BOTH);
  });

  it("is one row when the unified log writes the acting application the documented way", () => {
    const documented = [twinCredential(), twinGrant(), twinAction({ documentedActor: true })];
    for (const input of orders(paths(graphOf(PATH)), paths(ualOf(documented)))) {
      const out = correlateEvents(input);
      expect(out).toHaveLength(1);
      expect(sourcesOf(out[0])).toEqual(BOTH);
      expect(out[0].description).toContain("three of four stages");
    }
  });

  it("has the same grade and stages from the unified log alone (#4225)", () => {
    const documented = ualOf([twinCredential(), twinGrant(), twinAction({ documentedActor: true })]);
    const [fromEntra] = paths(graphOf(PATH));
    const out = paths(documented);
    expect(out).toHaveLength(1);
    expect(out[0].severity).toBe("Medium");
    expect(out[0].severity).toBe(fromEntra.severity);
    for (const { description } of [out[0], fromEntra]) {
      expect(description).toContain("three of four stages");
      expect(description).toContain("acted: Add member to role");
      expect(description).not.toContain("directory change by this application");
    }
    const records = (out[0].canonical?.evidence.rawRecords ?? []).map((r) => r.recordId);
    expect(records).toEqual(documented.map((r) => r.Id));
  });

  it("joins whatever the application is called (#4325)", () => {
    const action = twinAction({ documentedActor: true }).unified;
    const [, ...ids] = action.Actor as object[];
    for (const name of ["User", "a@example.invalid", "5e0a6f4d-4444-4ddd-beee-0000000000ff"]) {
      const named = { ...action, Actor: [{ ID: name, Type: 1 }, ...ids] };
      const [row] = paths([...ualOf([twinCredential(), twinGrant()]), named]);
      expect(row.severity).toBe("Medium");
      expect(row.description).toContain("acted: Add member to role");
    }
  });

  it("a change by a user is no step of an application the same actor list names (#4225)", () => {
    const action = twinAction({ documentedActor: true }).unified;
    const mixed = { ...action, Actor: [...(action.Actor as object[]), { ID: "User", Type: 2 }] };
    const [row] = paths([...ualOf([twinCredential(), twinGrant()]), mixed]);
    expect(row.severity).toBe("Low");
    expect(row.description).not.toContain("acted:");
  });

  it("two applications with one name stay two summaries, each with two sources", () => {
    const both = [...PATH, twinCredential({ app: "b", at: 20 }), twinGrant({ app: "b", at: 140 })];
    const out = correlateEvents([...paths(graphOf(both)), ...paths(ualOf(both))]);
    expect(out).toHaveLength(2);
    expect(out.map(sourcesOf)).toEqual([BOTH, BOTH]);
    expect(new Set(out.map((e) => e.canonical?.entra?.appId)).size).toBe(2);
  });

  it("stays two summaries when one log lacks a change, or a change names no request", () => {
    const extra = twinGrant({ at: 200, value: "Directory.Read.All" });
    const failed = twinCredential({ at: 210, key: "k-other", failed: true });
    const noRequest = [{ ...PATH[0].entra, correlationId: "" }, PATH[1].entra, PATH[2].entra];
    for (const [a, b] of [
      [graphOf([...PATH, extra]), ualOf(PATH)],
      [graphOf(PATH), ualOf([...PATH, extra])],
      [graphOf([...PATH, failed]), ualOf(PATH)],
      [noRequest, ualOf(PATH)],
    ])
      expect(correlateEvents([...paths(a), ...paths(b)])).toHaveLength(2);
    const same = [...PATH, extra, failed];
    expect(correlateEvents([...paths(graphOf(same)), ...paths(ualOf(same))])).toHaveLength(1);
  });

  it("names the log the changes came from, and never takes a prompt seat of a cloud operation", () => {
    const [alone] = paths(ualOf(PATH));
    expect(alone.sources).toEqual(["Microsoft 365"]);
    expect(cloudOperationKey(alone)).toBeNull();
    const [merged] = correlateEvents([alone, ...paths(graphOf(PATH))]);
    expect(cloudOperationKey(merged)).toBeNull();
  });
});

describe("the privilege path when one upload holds both logs (#4180)", () => {
  it.each<[string, object[], string]>([
    ["without sign-ins", [], "three of four stages"],
    ["with the sign-in", [twinSignIn()], "all four stages in order"],
    ["with a sign-in that names no tenant", [{ ...twinSignIn(), resourceTenantId: "" }], "all four stages"],
  ])("%s: one summary, each step once", (_name, signIns, stages) => {
    const out = paths([...graphOf(PATH), ...signIns, ...ualOf(PATH)]);
    expect(out).toHaveLength(1);
    const { description } = out[0];
    expect(times(description, "credential added by")).toBe(1);
    expect(times(description, "privileged capability granted by")).toBe(1);
    expect(times(description, "acted: Add member to role")).toBe(1);
    expect(description).not.toContain("other episode");
    expect(description).toContain(stages);
    expect(out[0].sources).toHaveLength(1); // one derived row is not two tools that agree
  });

  it("a change only one log holds is a step of the same row", () => {
    const extra = twinGrant({ at: 200, value: "Directory.Read.All" });
    for (const records of [
      [...graphOf([...PATH, extra]), ...ualOf(PATH)],
      [...graphOf(PATH), ...ualOf([...PATH, extra])],
    ]) {
      const out = paths(records);
      expect(out).toHaveLength(1);
      expect(times(out[0].description, "application permission Directory.Read.All")).toBe(1);
    }
  });

  it("a real second credential is still another episode", () => {
    const two = [twinCredential({ at: -60, key: "k-first" }), ...PATH];
    const [out, ...rest] = paths([...graphOf(two), ...ualOf(two)]);
    expect(rest).toEqual([]);
    expect(out.description).toContain("1 other episode:");
  });
});

describe("singleReadings (#4180)", () => {
  it("blanks the unified copy in place, gives the Entra copy the tenant, and changes no input", () => {
    const records = [PATH[0].unified, twinSignIn(), PATH[0].entra, PATH[1].entra];
    const before = structuredClone(records);
    const out = singleReadings(records);
    expect(records).toEqual(before);
    expect(out).toEqual([
      {},
      records[1],
      { ...PATH[0].entra, tenantId: TWIN_TENANT },
      { ...PATH[1].entra, tenantId: TWIN_TENANT },
    ]);
  });

  it("pairs nothing when one log uses the id twice, or the two are 5 seconds apart", () => {
    const { entra: one, unified: other } = PATH[0];
    const twice = [one, { ...one, id: "rec-again" }, other];
    expect(singleReadings(twice)).toEqual(twice);
    const later = [one, { ...other, CreationTime: "2024-05-01T10:00:05" }];
    expect(singleReadings(later)).toEqual(later);
  });

  it("gives no tenant when the paired unified records name two", () => {
    const records = [
      PATH[0].entra,
      PATH[1].entra,
      PATH[0].unified,
      { ...PATH[1].unified, OrganizationId: TENANT },
    ];
    expect(singleReadings(records)).toEqual([PATH[0].entra, PATH[1].entra, {}, {}]);
  });
});

describe("the privilege path through the import pipeline (#4180)", () => {
  const ENTRA = JSON.stringify([...graphOf(PATH), twinSignIn()]);
  const UNIFIED = JSON.stringify(ualOf(PATH));

  it.each<[string, string[]]>([
    ["Entra audit log first", [ENTRA, UNIFIED]],
    ["unified log first", [UNIFIED, ENTRA]],
    ["both imported twice", [ENTRA, UNIFIED, ENTRA, UNIFIED]],
  ])("%s: one summary with two sources", async (_name, files) => {
    const out = (await importAll(files)).forensicTimeline.filter(isPath);
    expect(out).toHaveLength(1);
    expect(sourcesOf(out[0])).toEqual(BOTH);
    expect(out[0].severity).toBe("High");
  });

  it("the automatic finding of the summary does not call the two logs two tools", async () => {
    const both = await importAll([ENTRA, UNIFIED]);
    const forensicTimeline = both.forensicTimeline
      .filter(isPath)
      .map((e) => ({ ...e, relatedFindingIds: [] }));
    const state = { ...both, findings: [], forensicTimeline };
    const eligible = new Set(forensicTimeline.map((e) => e.id));
    const { findings } = backfillHighSeverityFindings(state, eligible, "2026-04-03T00:00:00Z");
    expect(findings.length).toBeGreaterThan(0);
    for (const f of findings) expect(f.confidenceReason).not.toMatch(/distinct tools/);
  });
});
