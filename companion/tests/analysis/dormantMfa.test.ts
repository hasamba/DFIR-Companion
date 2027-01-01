// A long-unused account that registers a new MFA method: one Medium row, through the real importers,
// from sign-in and audit logs uploaded in any order.
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { SignInLeadBuilder } from "../../src/analysis/signInLeads.js";
import { mfaMarks } from "../../src/analysis/mfaRegistration.js";
import { DormantMfaBuilder } from "../../src/analysis/dormantMfa.js";
import { dormantMfaPass } from "../../src/analysis/ingest/dormantMfaRows.js";
import type { ImportContext } from "../../src/analysis/ingest/importContext.js";
import type { PersonSignIn } from "../../src/analysis/personSignInRow.js";

const DAY = 86_400_000;
const REG = Date.parse("2026-12-20T10:00:00Z");
const iso = (daysBefore: number, minutes = 0) =>
  new Date(REG - daysBefore * DAY + minutes * 60_000).toISOString();
const upn = (user: string) => `${user}@acme.example`;

let serial = 0;
const guid = () => `00000000-0000-4000-9000-${String(++serial).padStart(12, "0")}`;

const signIn = (user: string, at: string, ip = "192.0.2.10") => ({
  id: guid(),
  createdDateTime: at,
  userPrincipalName: upn(user),
  appDisplayName: "Office 365 Exchange Online",
  ipAddress: ip,
  resourceTenantId: "00000000-0000-4000-8000-00000000000a",
  status: { errorCode: 0 },
});
/** Two other people who sign in every second day: the logs cover the time. */
const colleagues = (from = 60, to = 0) =>
  Array.from({ length: Math.floor((from - to) / 2) }, (_, i) => iso(from - i * 2)).flatMap((at) => [
    signIn("bob", at),
    signIn("carol", at),
  ]);
const audit = (activityDisplayName: string, at = iso(0), extra: Record<string, unknown> = {}) => ({
  id: guid(),
  activityDateTime: at,
  activityDisplayName,
  result: "success",
  category: "UserManagement",
  initiatedBy: { user: { userPrincipalName: upn("alice"), ipAddress: "203.0.113.9" } },
  targetResources: [{ type: "User", userPrincipalName: upn("alice"), modifiedProperties: [] }],
  ...extra,
});
const registered = (at = iso(0), extra: Record<string, unknown> = {}) =>
  audit("User registered security info", at, extra);
/** The same action as Microsoft's own service records it: no person and no address. */
const serviceRecord = (at: string) =>
  audit("Update user", at, {
    initiatedBy: { app: { displayName: "Azure MFA StrongAuthenticationService" } },
    targetResources: [
      {
        type: "User",
        userPrincipalName: upn("alice"),
        modifiedProperties: [
          { displayName: "StrongAuthenticationMethod", oldValue: "[]", newValue: '[{"MethodType":6}]' },
        ],
      },
    ],
  });

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-dormant-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const store = new AuthObservationStore(cases, 168);
  const pipeline = new AnalysisPipeline({
    stateStore,
    authObservationStore: store,
    cloudRecordStore: new CloudRecordStore(cases),
    superTimelineStore: new SuperTimelineStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  let n = 0;
  const opts = () => {
    n++;
    return { label: `u${n}.json`, idPrefix: `u${n}`, importedAt: "2026-12-30T00:00:00Z" };
  };
  const add = (records: unknown[]) => pipeline.importM365("c1", JSON.stringify(records), opts());
  const stream = async (records: unknown[]) => {
    const path = join(root, "stream.json");
    await writeFile(path, JSON.stringify(records));
    return pipeline.importCloudFile("c1", "m365", path, { ...opts(), batchRecords: 7 });
  };
  const state = () => stateStore.load("c1");
  const rows = async () => (await state()).forensicTimeline.filter((e) => e.id.startsWith("dormant-mfa-"));
  const notes = async () => JSON.stringify((await state()).timeline ?? []);
  return { add, stream, rows, notes, store };
}

const NOT_CHECKED = /not checked for a long-unused account/;

describe("a long-unused account registers MFA", () => {
  it("is one Medium row that names the last sign-in and the return", async () => {
    const h = await harness();
    await h.add([
      ...colleagues(),
      signIn("alice", iso(47), "198.51.100.9"),
      signIn("alice", iso(0, -5), "203.0.113.9"),
      registered(),
      audit("User registered all required security info", iso(0, 1)),
    ]);
    const rows = await h.rows();
    expect(rows).toHaveLength(1);
    expect(rows[0].severity).toBe("Medium");
    expect(rows[0].mitreTechniques).toContain("T1098.005");
    expect(rows[0].description).toContain(upn("alice"));
    expect(rows[0].description).toMatch(/\b46 days\b/);
    expect(rows[0].description).toContain("198.51.100.9");
    expect(rows[0].description).toContain("203.0.113.9");
    expect(rows[0].description).toContain("(last:");
    expect(rows[0].description).toContain("signed in again at");
  });

  it("does not depend on the order of the uploads", async () => {
    const logs = [...colleagues(), signIn("alice", iso(47))];
    for (const uploads of [
      [logs, [registered()]],
      [[registered()], logs],
    ]) {
      const h = await harness();
      for (const u of uploads) await h.add(u);
      expect(await h.rows()).toHaveLength(1);
    }
  });

  it("is the same from a streamed import", async () => {
    const h = await harness();
    await h.stream([...colleagues(), signIn("alice", iso(47)), registered()]);
    expect(await h.rows()).toHaveLength(1);
  });

  it("adds no second row on a re-import", async () => {
    const h = await harness();
    const logs = [...colleagues(), signIn("alice", iso(47)), registered()];
    await h.add(logs);
    await h.add(logs);
    expect(await h.rows()).toHaveLength(1);
  });

  it("belongs to the uploads that show it, not to a later unrelated one", async () => {
    const h = await harness();
    await h.add([...colleagues(), signIn("alice", iso(47)), registered()]);
    const [before] = await h.rows();
    for (const later of [signIn("dave", iso(9)), signIn("dave", iso(-3)), signIn("alice", iso(-3))])
      await h.add([later]);
    expect(await h.rows()).toEqual([before]);
  });

  it("shows the person's own registration, not the service record written a second before", async () => {
    const h = await harness();
    const service = serviceRecord(iso(0, -1));
    await h.add([...colleagues(), signIn("alice", iso(47)), service, registered()]);
    const rows = await h.rows();
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toContain("203.0.113.9");
    expect(rows[0].description).not.toContain("StrongAuthenticationService");
  });

  it("finds it when the attacker signs in for days before registering", async () => {
    const h = await harness();
    await h.add([...colleagues(), signIn("alice", iso(47)), signIn("alice", iso(4)), registered()]);
    expect(await h.rows()).toHaveLength(1);
  });

  it("names the administrator who registered it", async () => {
    const h = await harness();
    const by = { initiatedBy: { user: { userPrincipalName: upn("dave"), ipAddress: "203.0.113.9" } } };
    await h.add([
      ...colleagues(),
      signIn("alice", iso(47)),
      audit("Admin registered security info", iso(0), by),
    ]);
    expect((await h.rows())[0].description).toContain(upn("dave"));
  });

  it("says when no earlier sign-in is known at all", async () => {
    const h = await harness();
    await h.add([...colleagues(), registered()]);
    const [row] = await h.rows();
    expect(row.description).toMatch(/no earlier successful sign-in/);
    expect(row.description).toMatch(/weaker evidence/);
  });

  it("does not say 'again' of the first sign-in the logs hold", async () => {
    const h = await harness();
    await h.add([...colleagues(), signIn("alice", iso(0, -5)), registered()]);
    const [row] = await h.rows();
    expect(row.description).toMatch(/no earlier successful sign-in/);
    expect(row.description).toContain(`; signed in at ${iso(0, -5)}`);
    expect(row.description).not.toContain("signed in again");
  });
});

describe("how many registrations were not checked (#4428)", () => {
  const notChecked = (n: number) =>
    new RegExp(`(?<!\\d)${n} MFA registration\\(s\\) in this case not checked`);

  it("counts one action written as several records once", async () => {
    const h = await harness();
    await h.add([
      ...colleagues(10),
      serviceRecord(iso(0, -1)),
      registered(),
      audit("User registered all required security info", iso(0, 1)),
    ]);
    expect(await h.notes()).toMatch(notChecked(1));
  });

  it("counts the same account on two days twice", async () => {
    const h = await harness();
    await h.add([...colleagues(10), registered(iso(1)), registered()]);
    expect(await h.notes()).toMatch(notChecked(2));
  });

  const mark = (timestamp: string): PersonSignIn => ({
    timestamp,
    provider: "entra",
    account: upn("alice"),
    ip: "203.0.113.9",
    mark: "mfa-registered",
  });

  it("does not count an account-day that another record of it did judge", () => {
    const builder = new DormantMfaBuilder([mark(iso(0, -60)), mark(iso(0, 300))]);
    // Exactly 7 days back, between the two times of day: the 09:00 record reads it as the return
    // and cannot be checked, the 15:00 record reads it as use.
    builder.add([{ timestamp: iso(7, 120), provider: "entra", account: upn("alice"), ip: "192.0.2.10" }]);
    const report = builder.finish();
    expect([...report.verdicts.values()].map((v) => v.state)).toEqual(["unsupported"]);
    expect(report.unchecked).toEqual([]);
  });

  it("counts account-days when the case holds too many sign-ins to read", async () => {
    const marks = [mark(iso(0, -1)), mark(iso(0)), mark(iso(0, 1))];
    const store = { personSignInMarks: async () => marks, personSignInCount: async () => 2_000_001 };
    const ctx = { opts: { authObservationStore: store } } as unknown as ImportContext;
    const at = Date.parse(iso(0));
    const { note } = await dormantMfaPass(ctx, "c1", { span: { lo: at, hi: at }, accounts: new Map() });
    expect(note).toMatch(notChecked(1));
    expect(note).toContain("too many sign-ins");
  });
});

describe("what gives no row", () => {
  it("an account in normal use", async () => {
    const h = await harness();
    await h.add([...colleagues(), signIn("alice", iso(47)), signIn("alice", iso(20)), registered()]);
    expect(await h.rows()).toEqual([]);
    expect(await h.notes()).not.toMatch(NOT_CHECKED);
  });

  it("a guest in normal use, whose sign-ins carry the home address", async () => {
    const h = await harness();
    const target = {
      targetResources: [
        { type: "User", userPrincipalName: "frank_example.org#EXT#@acme.example", modifiedProperties: [] },
      ],
    };
    const guest = { ...signIn("frank", iso(12)), userPrincipalName: "frank@example.org" };
    await h.add([...colleagues(), guest, registered(iso(0), target)]);
    expect(await h.rows()).toEqual([]);
  });

  it("a new account", async () => {
    const h = await harness();
    await h.add([...colleagues(), audit("Add user", iso(3)), registered()]);
    expect(await h.rows()).toEqual([]);
  });

  it("logs that do not reach back far enough, or have a hole: the import says so", async () => {
    for (const logs of [colleagues(10), [...colleagues(60, 40), ...colleagues(8)]]) {
      const h = await harness();
      await h.add([...logs, signIn("alice", iso(47)), registered()]);
      expect(await h.rows()).toEqual([]);
      expect(await h.notes()).toMatch(NOT_CHECKED);
    }
  });

  it("an export of one person's sign-ins only", async () => {
    const h = await harness();
    await h.add([signIn("alice", iso(47)), registered()]);
    expect(await h.rows()).toEqual([]);
    expect(await h.notes()).toMatch(NOT_CHECKED);
  });

  it("says it once: a later upload from another time does not repeat the note", async () => {
    const h = await harness();
    await h.add([signIn("alice", iso(47)), registered()]);
    const count = async () => (await h.notes()).split("not checked for a long-unused account").length - 1;
    const before = await count();
    await h.add([signIn("dave", iso(-3))]);
    expect(before).toBeGreaterThan(0);
    expect(await count()).toBe(before);
  });

  it("a failed registration", async () => {
    const h = await harness();
    await h.add([...colleagues(), signIn("alice", iso(47)), registered(iso(0), { result: "failure" })]);
    expect(await h.rows()).toEqual([]);
  });
});

describe("later evidence", () => {
  it("marks the row as no longer supported when a later upload fills the silence", async () => {
    const h = await harness();
    await h.add([...colleagues(), signIn("alice", iso(47)), registered()]);
    await h.add([signIn("alice", iso(15))]);
    const rows = await h.rows();
    expect(rows).toHaveLength(1);
    expect(rows[0].description).toMatch(/\[later evidence: no longer supported/);
  });

  it("keeps registrations out of the Unusual Sign-ins panel", async () => {
    const h = await harness();
    await h.add([registered()]);
    const { signIns } = await h.store.personSignInPage("c1");
    expect(signIns).toHaveLength(1);
    const builder = new SignInLeadBuilder({ geoOf: () => undefined, namedAt: () => [] });
    builder.add(signIns);
    const none = new SignInLeadBuilder({ geoOf: () => undefined, namedAt: () => [] });
    expect(builder.finish()).toEqual(none.finish());
  });
});

describe("what counts as a registration", () => {
  const ual = (ModifiedProperties: unknown[], extra: Record<string, unknown> = {}) => ({
    Id: guid(),
    CreationTime: "2026-12-20T10:00:00",
    Operation: "Update user.",
    Workload: "AzureActiveDirectory",
    RecordType: 8,
    ResultStatus: "Success",
    UserId: upn("dave"),
    ObjectId: upn("alice"),
    ModifiedProperties,
    ...extra,
  });
  const prop = (Name: string, OldValue: unknown, NewValue: unknown) => ({
    Name,
    OldValue: JSON.stringify(OldValue),
    NewValue: JSON.stringify(NewValue),
  });
  const phone = { DeviceName: "phone", DeviceTag: "SoftwareTokenActivated" };

  it("a method, authenticator app or phone number added in the Unified Audit Log", () => {
    for (const p of [
      prop("StrongAuthenticationMethod", [], [{ MethodType: 6, Default: true }]),
      prop("StrongAuthenticationPhoneAppDetail", [phone], [phone, { ...phone, DeviceName: "other" }]),
      prop("StrongAuthenticationUserDetails", [{ PhoneNumber: null }], [{ PhoneNumber: "+1 5550100" }]),
    ])
      expect(mfaMarks(ual([p]))).toMatchObject([
        { mark: "mfa-registered", account: upn("alice"), by: upn("dave") },
      ]);
  });

  it("without an address the record does not really state", () => {
    const p = prop("StrongAuthenticationMethod", [], [{ MethodType: 6 }]);
    expect(mfaMarks(ual([p], { ActorIpAddress: "<null>" }))[0].ip).toBe("");
  });

  it("not an app that was only used, a method removed, or another change", () => {
    for (const p of [
      prop("StrongAuthenticationPhoneAppDetail", [{ ...phone, Last: 1 }], [{ ...phone, Last: 2 }]),
      prop("StrongAuthenticationMethod", [{ MethodType: 6 }], []),
      prop("StrongAuthenticationUserDetails", [{ PhoneNumber: "+1 5550100" }], [{ PhoneNumber: null }]),
      prop("Department", "a", "b"),
    ])
      expect(mfaMarks(ual([p]))).toEqual([]);
  });

  it("not a registration that was only started, cancelled or deleted", () => {
    for (const op of [
      "User started security info registration",
      "User canceled security info registration",
      "User deleted security info",
    ])
      expect(mfaMarks(audit(op))).toEqual([]);
  });
});
