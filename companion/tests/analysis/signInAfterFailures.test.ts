// #4010 — a successful sign-in after failures or an MFA block on the same account, from another
// address or client, is High. Through the real import paths: Entra and UAL, one upload and two, the
// streamed import, and the benign counterparts that must not change.
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { parseLoginEvent } from "../../src/analysis/loginGraph.js";

const TENANT = "00000000-0000-4000-8000-00000000000a";
const ACCOUNT = "adm.user@example.com";
const BAD = "198.51.100.7";
const OTHER = "203.0.113.20";
const BASE = Date.parse("2026-06-01T21:00:00Z");
const MIN = 60_000;
const BROWSER = "Mozilla/5.0 (Windows NT 10.0) Chrome/125.0";
const SHELL = "Mozilla/5.0 (Windows NT 10.0; en-US) WindowsPowerShell/5.1";

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-signinafter-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    authObservationStore: new AuthObservationStore(cases, 168),
    superTimelineStore: new SuperTimelineStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const write = async (name: string, body: string) => {
    const p = join(root, name);
    await writeFile(p, body);
    return p;
  };
  return { pipeline, write };
}

let seq = 0;
const nextId = () => `00000000-0000-4000-9000-${String(++seq).padStart(12, "0")}`;
const iso = (at: number) => new Date(BASE + at * MIN).toISOString();

function signIn(at: number, errorCode: number, ip: string, over: Record<string, unknown> = {}) {
  return {
    id: nextId(),
    createdDateTime: iso(at),
    userPrincipalName: ACCOUNT,
    appDisplayName: "Microsoft Azure CLI",
    ipAddress: ip,
    userAgent: BROWSER,
    isInteractive: true,
    resourceTenantId: TENANT,
    status: { errorCode },
    ...over,
  };
}
const wrong = (at: number, ip = BAD, over = {}) => signIn(at, 50126, ip, over);
const blocked = (at: number, ip = BAD, over = {}) => signIn(at, 50079, ip, over);
const ok = (at: number, ip = OTHER, over = {}) => signIn(at, 0, ip, over);
const five = () => [0, 5, 10, 15, 20].map((m) => wrong(m));

function ual(at: number, op: "UserLoggedIn" | "UserLoginFailed", ip: string, errorNumber = "0") {
  return {
    Id: nextId(),
    CreationTime: iso(at).replace(/\.000Z$/, ""),
    Operation: op,
    Workload: "AzureActiveDirectory",
    RecordType: 15,
    UserId: ACCOUNT,
    ClientIP: ip,
    OrganizationId: TENANT,
    ResultStatus: op === "UserLoggedIn" ? "Success" : "Failed",
    ErrorNumber: errorNumber,
    ...(op === "UserLoginFailed" ? { LogonError: "InvalidUserNameOrPassword" } : {}),
    ExtendedProperties: [{ Name: "UserAgent", Value: BROWSER }],
  };
}

const opts = (idPrefix: string) => ({
  label: `${idPrefix}.json`,
  idPrefix,
  importedAt: "2026-06-03T00:00:00Z",
});
const found = (events: ForensicEvent[]) =>
  events.filter((e) => e.description.startsWith("Sign-in after failures"));

async function importAll(...uploads: unknown[][]) {
  const { pipeline } = await harness();
  let events: ForensicEvent[] = [];
  for (const [i, u] of uploads.entries())
    events = (await pipeline.importM365("c1", JSON.stringify(u), opts(`m${i + 1}`))).forensicTimeline;
  return events;
}

describe("sign-in after failures or an MFA block (#4010)", () => {
  it("5 failures from one address, then a success from another an hour later: High, naming the failures", async () => {
    const rows = found(await importAll([...five(), ok(80, OTHER, { userAgent: SHELL })]));
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("High");
    expect(rows[0].timestamp).toBe(iso(80));
    expect(rows[0].description).toContain(`from ${OTHER}`);
    expect(rows[0].description).toContain(`5 failed sign-ins from ${BAD} between ${iso(0)} and ${iso(20)}`);
    expect(rows[0].mitreTechniques).toEqual(expect.arrayContaining(["T1078.004", "T1110"]));
    expect(parseLoginEvent(rows[0])).toBeNull();
  });

  it("an MFA block from one address, then a success from another: High", async () => {
    const rows = found(await importAll([blocked(0), ok(5)]));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain("1 MFA block (50079)");
  });

  it("same address, another client: High", async () => {
    const rows = found(await importAll([blocked(0), ok(5, BAD, { userAgent: SHELL })]));
    expect(rows).toHaveLength(1);
  });

  it.each([
    ["a mistyped password, then success from the same address and client", [wrong(0), ok(1, BAD)]],
    ["five mistyped passwords, then success from the same place", [...five(), ok(21, BAD)]],
    ["a success with no earlier failures", [ok(0)]],
    ["two failures only", [wrong(0), wrong(1), ok(5)]],
    ["failures more than 24 hours earlier", [...five(), ok(26 * 60)]],
    ["a non-interactive success", [...five(), ok(30, OTHER, { isInteractive: false })]],
    [
      "an MFA interrupt completed in the same sign-in flow",
      [blocked(0, BAD, { correlationId: "flow-1" }), ok(1, OTHER, { correlationId: "flow-1" })],
    ],
    [
      "an address the account already signed in from, while someone else guesses",
      [ok(-60), ...five(), ok(30)],
    ],
    ["a later sign-in after the block was already answered", [blocked(0), ok(1, BAD), ok(60)]],
    [
      "failures on another account",
      [...five().map((r) => ({ ...r, userPrincipalName: "other.user@example.com" })), ok(30)],
    ],
  ])("unchanged: %s", async (_name, records) => {
    expect(found(await importAll(records))).toHaveLength(0);
  });

  it("still fires for a third address after the owner signed in from their own", async () => {
    const third = "192.0.2.44";
    const rows = found(await importAll([ok(-60), ...five(), ok(30), ok(40, third)]));
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain(`from ${third}`);
  });

  it("fires once for an address, however often it signs in afterwards", async () => {
    expect(found(await importAll([...five(), ok(80), ok(90), ok(200)]))).toHaveLength(1);
  });

  it("leaves the MFA-fatigue row of a mixed Entra and UAL upload as it was", async () => {
    const denied = (m: number) =>
      signIn(m, 500121, BAD, {
        status: { errorCode: 500121, additionalDetails: "MFA denied; user declined" },
      });
    const events = await importAll([denied(0), denied(1), denied(2), ok(3), ual(3, "UserLoggedIn", OTHER)]);
    const fatigue = events.filter((e) => e.description.startsWith("Possible MFA fatigue"));
    expect(fatigue).toHaveLength(1);
    expect(fatigue[0].description).toContain("3 rejected or timed-out MFA prompts");
  });

  it("finds failures and success in separate uploads, in either order, once", async () => {
    const failures = five();
    const success = [ok(80)];
    expect(found(await importAll(failures, success))).toHaveLength(1);
    expect(found(await importAll(success, failures))).toHaveLength(1);
    expect(found(await importAll([...failures, ...success], [...failures, ...success]))).toHaveLength(1);
  });

  it("applies to the UAL UserLoggedIn copy, and counts the two copies of one failure once", async () => {
    const failed = (m: number) => ual(m, "UserLoginFailed", BAD, "50126");
    const rows = found(await importAll([failed(0), failed(1), failed(2), ual(30, "UserLoggedIn", OTHER)]));
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("High");
    expect(rows[0].description).toContain("3 failed sign-ins");

    const both = [wrong(0), failed(0), wrong(1), failed(1), ual(30, "UserLoggedIn", OTHER)];
    expect(found(await importAll(both))).toHaveLength(0);
  });

  it("gives one row when the Entra and UAL copies of the success are both imported", async () => {
    const rows = found(await importAll([...five(), ok(80)], [ual(80, "UserLoggedIn", OTHER)]));
    expect(rows).toHaveLength(1);
  });

  it("never counts a UAL logon as a password-spray attempt", async () => {
    const accounts = Array.from({ length: 30 }, (_, i) => ({
      ...ual(i, "UserLoginFailed", BAD, "50126"),
      UserId: `user${i}@example.com`,
    }));
    const events = await importAll(accounts, [wrong(40)]);
    expect(events.filter((e) => e.description.startsWith("Password-spray"))).toHaveLength(0);
  });

  it("fires from a streamed import", async () => {
    const { pipeline, write } = await harness();
    const path = await write("s.json", JSON.stringify([...five(), ok(80)]));
    const r = await pipeline.importCloudFile("c1", "m365", path, { ...opts("s1"), batchRecords: 1 });
    expect(found(r.state.forensicTimeline)).toHaveLength(1);
  });
});
