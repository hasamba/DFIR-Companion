// #4011 — Conditional Access named locations end to end: the grade of the change, the label on
// addresses inside a location (either upload order), and the High row for MFA skipped through a
// trusted location. All values are synthetic (documentation address ranges).
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import { parseM365Audit } from "../../src/analysis/m365Import.js";
import { renderEventLine } from "../../src/analysis/ai/eventLine.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";
import { nameAddresses } from "../../src/analysis/namedLocationCarry.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";

const TENANT = "00000000-0000-4000-8000-00000000000a";
const LOC = "00000000-0000-4000-8000-0000000000c1";
const INSIDE = "203.0.113.20";
const OUTSIDE = "198.51.100.7";
const day = (hhmm: string) => `2026-06-01T${hhmm}:00Z`;
const HIGH_HEAD = "MFA skipped through a trusted location";

const location = (cidrs: string[], isTrusted: boolean) =>
  JSON.stringify({
    id: LOC,
    displayName: "branch egress",
    ipRanges: cidrs.map((cidrAddress) => ({ cidrAddress })),
    isTrusted,
  });

let seq = 0;
function change(
  op: string,
  at: string,
  oldValue: string | null,
  newValue: string | null,
  result = "success",
) {
  seq++;
  return {
    id: `Directory_${seq}`,
    activityDisplayName: op,
    activityDateTime: at,
    result,
    category: "Policy",
    initiatedBy: { user: { id: "u-admin", userPrincipalName: "admin@example.com", ipAddress: OUTSIDE } },
    targetResources: [
      {
        id: LOC,
        displayName: "branch egress",
        type: "Policy",
        modifiedProperties: [{ displayName: "NamedLocation", oldValue, newValue }],
      },
    ],
  };
}
const add = (cidrs = [`${INSIDE}/32`], trusted = true, at = day("17:21")) =>
  change("Add named location", at, null, location(cidrs, trusted));

function signIn(at: string, ip: string, errorCode: number, over: Record<string, unknown> = {}) {
  seq++;
  return {
    id: `00000000-0000-4000-9000-${String(seq).padStart(12, "0")}`,
    createdDateTime: at,
    userPrincipalName: "adm.user@example.com",
    appDisplayName: "Azure Portal",
    ipAddress: ip,
    resourceTenantId: TENANT,
    homeTenantId: TENANT,
    status: { errorCode },
    ...over,
  };
}
const block = (at = day("22:29"), ip = OUTSIDE) => signIn(at, ip, 50079);
const success = (at = day("22:59"), ip = INSIDE, over: Record<string, unknown> = {}) =>
  signIn(at, ip, 0, over);

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-namedloc-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    authObservationStore: new AuthObservationStore(cases, 168),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  let n = 0;
  const run = async (records: unknown[]): Promise<InvestigationState> => {
    const before = await stateStore.load("c1");
    n++;
    await pipeline.importM365("c1", JSON.stringify(records), {
      label: `u${n}.json`,
      idPrefix: `u${n}`,
      importedAt: "2026-06-02T00:00:00Z",
    });
    await settleForensicImport(
      {
        stateStore,
        autoTagImported: async () => {},
        demoteForensicForCase: async (id) => stateStore.load(id),
      },
      "c1",
      before,
    );
    return stateStore.load("c1");
  };
  return { run };
}

const skipped = (s: InvestigationState) =>
  s.forensicTimeline.filter((e) => e.description.startsWith(HIGH_HEAD));
const signInRow = (s: InvestigationState, ip: string) =>
  s.forensicTimeline.find((e) => e.description.startsWith("Entra sign-in") && e.description.includes(ip));

const grade = (rec: unknown) => parseM365Audit(JSON.stringify([rec])).events[0];

describe("named location changes are graded (#4011)", () => {
  it("adding a trusted named location is Medium and names it and its range", () => {
    const e = grade(add());
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("branch egress");
    expect(e.description).toContain(`${INSIDE}/32`);
  });

  it("widening a trusted location, or making one trusted, is Medium", () => {
    const narrow = location([`${INSIDE}/32`], true);
    const wide = location(["203.0.113.0/24"], true);
    expect(grade(change("Update named location", day("10:00"), narrow, wide)).severity).toBe("Medium");
    const untrusted = location([`${INSIDE}/32`], false);
    expect(grade(change("Update named location", day("10:00"), untrusted, narrow)).severity).toBe("Medium");
  });

  it("an untrusted add, a narrowing and a delete are Low", () => {
    expect(grade(add([`${INSIDE}/32`], false)).severity).toBe("Low");
    const narrow = location([`${INSIDE}/32`], true);
    const wide = location(["203.0.113.0/24"], true);
    expect(grade(change("Update named location", day("10:00"), wide, narrow)).severity).toBe("Low");
    expect(grade(change("Delete named location", day("10:00"), narrow, null)).severity).toBe("Low");
  });

  it("reads the unified audit log shape too", () => {
    const e = grade({
      CreationTime: day("17:21"),
      Operation: "Add named location.",
      RecordType: 8,
      ResultStatus: "Success",
      Workload: "AzureActiveDirectory",
      OrganizationId: TENANT,
      UserId: "admin@example.com",
      Id: "ual-1",
      Target: [{ ID: "branch egress", Type: 3 }],
      ModifiedProperties: [
        { Name: "NamedLocation", OldValue: "", NewValue: location([`${INSIDE}/32`], true) },
      ],
    });
    expect(e.severity).toBe("Medium");
    expect(e.description).toContain("branch egress");
  });
});

describe("addresses inside a named location are labelled (#4011)", () => {
  const LABEL = `${INSIDE} (trusted named location "branch egress")`;

  it("labels a sign-in row imported after the location, on the row and in the AI prompt line", async () => {
    const { run } = await harness();
    await run([add()]);
    const s = await run([success(day("22:59"), INSIDE, { riskLevelDuringSignIn: "medium" })]);
    const row = signInRow(s, INSIDE)!;
    expect(row.description).toContain(LABEL);
    expect(renderEventLine(row)).toContain(LABEL);
  });

  it("labels a sign-in row imported BEFORE the location", async () => {
    const { run } = await harness();
    await run([success(day("22:59"), INSIDE, { riskLevelDuringSignIn: "medium" })]);
    const s = await run([add()]);
    expect(signInRow(s, INSIDE)!.description).toContain(LABEL);
  });

  it("labels once when the same sign-in is uploaded again, and follows the location in force", async () => {
    const { run } = await harness();
    await run([add()]);
    const risky = success(day("22:59"), INSIDE, { riskLevelDuringSignIn: "medium" });
    await run([risky]);
    const untrust = change(
      "Update named location",
      day("23:30"),
      location([`${INSIDE}/32`], true),
      location([`${INSIDE}/32`], false),
    );
    const s = await run([risky, untrust]);
    const rows = s.forensicTimeline.filter(
      (e) => e.description.startsWith("Entra sign-in") && e.description.includes(INSIDE),
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].description.split("named location:")).toHaveLength(2);
    expect(rows[0].description).toContain(LABEL); // trusted at 22:59, untrusted only from 23:30
  });

  it("does not label an address outside the range, or a time before the location existed", async () => {
    const { run } = await harness();
    await run([add()]);
    const s = await run([
      success(day("22:59"), OUTSIDE, { riskLevelDuringSignIn: "medium" }),
      success(day("09:00"), INSIDE, { riskLevelDuringSignIn: "medium" }),
    ]);
    for (const e of s.forensicTimeline.filter((x) => x.description.startsWith("Entra sign-in")))
      expect(e.description).not.toContain("named location");
  });

  it("matches IPv6 ranges and leaves the login graph's reading of the row unchanged", async () => {
    const [e] = parseM365Audit(JSON.stringify([success(day("22:59"), "2001:db8::5")])).events;
    const row = { ...e, id: "x", relatedFindingIds: [], sourceScreenshots: [], mitreTechniques: [] };
    const labelled = nameAddresses(
      [row],
      [
        {
          key: LOC,
          at: "2026-06-01T00:00:00.000Z",
          before: null,
          after: { name: "lab", trusted: false, cidrs: ["2001:db8::/32"] },
        },
      ],
    )[0];
    expect(labelled.description).toContain('2001:db8::5 (named location "lab")');
    expect(parseLoginEvent(labelled)).toEqual(parseLoginEvent(row));
  });
});

describe("MFA skipped through a trusted location (#4011)", () => {
  it("is High for an MFA block outside, then a success from the trusted location", async () => {
    const { run } = await harness();
    await run([add()]);
    const s = await run([block(), success()]);
    const rows = skipped(s);
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("High");
    expect(rows[0].description).toContain("adm.user@example.com");
    expect(rows[0].description).toContain(OUTSIDE);
    expect(rows[0].description).toContain("50079");
    expect(rows[0].description).toContain(`${INSIDE} (trusted named location "branch egress")`);
  });

  it("fires when the named location is uploaded after the sign-ins, once", async () => {
    const { run } = await harness();
    await run([block(), success()]);
    await run([add()]);
    const s = await run([add([`${INSIDE}/32`], true, day("17:22"))]);
    expect(skipped(s)).toHaveLength(1);
  });

  it.each([
    ["no earlier block", [success()]],
    ["the block is older than the window", [block(day("10:00")), success()]],
    ["the block came from the trusted location", [block(day("22:29"), INSIDE), success()]],
    [
      "the success did complete MFA",
      [block(), success(day("22:59"), INSIDE, { authenticationRequirement: "multiFactorAuthentication" })],
    ],
    [
      "the blocked address completed MFA first",
      [
        block(),
        success(day("22:31"), OUTSIDE, { authenticationRequirement: "multiFactorAuthentication" }),
        success(),
      ],
    ],
    ["the success is from outside the location", [block(), success(day("22:59"), "192.0.2.9")]],
  ])("stays quiet when %s", async (_why, records) => {
    const { run } = await harness();
    await run([add()]);
    expect(skipped(await run(records))).toHaveLength(0);
  });

  it("stays quiet when the location is not trusted, or was added after the success", async () => {
    const a = await harness();
    await a.run([add([`${INSIDE}/32`], false)]);
    expect(skipped(await a.run([block(), success()]))).toHaveLength(0);
    const b = await harness();
    await b.run([block(), success()]);
    expect(skipped(await b.run([add([`${INSIDE}/32`], true, day("23:30"))]))).toHaveLength(0);
  });
});
