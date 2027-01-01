// One import reads the person sign-in store for the long-unused account check, then reviews the rows
// the case holds (#4427). The review takes the first read's verdicts only while the store is
// unchanged: every case below must give what a second full read gives.
import { describe, it, expect, vi } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { PersonSignIn } from "../../src/analysis/personSignInRow.js";

const DAY = 86_400_000;
const REG = Date.parse("2026-12-20T10:00:00Z");
const iso = (daysBefore: number) => new Date(REG - daysBefore * DAY).toISOString();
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
const colleagues = () =>
  Array.from({ length: 30 }, (_, i) => iso(60 - i * 2)).flatMap((at) => [
    signIn("bob", at),
    signIn("carol", at),
  ]);
const registered = () => ({
  id: guid(),
  activityDateTime: iso(0),
  activityDisplayName: "User registered security info",
  result: "success",
  category: "UserManagement",
  initiatedBy: { user: { userPrincipalName: upn("alice"), ipAddress: "203.0.113.9" } },
  targetResources: [{ type: "User", userPrincipalName: upn("alice"), modifiedProperties: [] }],
});
/** A case that holds one long-unused row after this upload. */
const heldRow = () => [...colleagues(), signIn("alice", iso(47)), registered()];
const person = (at: string, extra: Partial<PersonSignIn> = {}): PersonSignIn => ({
  timestamp: at,
  provider: "entra",
  account: upn("alice"),
  ip: "192.0.2.5",
  recordId: "late",
  ...extra,
});
const other = { batch: "signin:person:other:1", label: "other.json" };
const UNSUPPORTED = /\[later evidence: no longer supported/;

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-reuse-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const store = new AuthObservationStore(cases, 168);
  const ledger = new CloudRecordStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    authObservationStore: store,
    cloudRecordStore: ledger,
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
  const rows = async () =>
    (await stateStore.load("c1")).forensicTimeline.filter((e) => e.id.startsWith("dormant-mfa-"));
  const row = async () => {
    const all = await rows();
    expect(all).toHaveLength(1);
    return all[0].description;
  };
  /** Runs `act` once, when this import's own person sign-ins are settled: after the first read. */
  const betweenReads = (act: () => Promise<unknown>) => {
    const settle = store.settle.bind(store);
    let done = false;
    vi.spyOn(store, "settle").mockImplementation(async (caseId, batch) => {
      await settle(caseId, batch);
      if (done || !batch.includes("person:")) return;
      done = true;
      await act();
    });
  };
  const reads = () => vi.spyOn(store, "personSignInPage");
  return { pipeline, opts, add, stream, row, betweenReads, reads, store, ledger };
}

describe("one read of the person sign-ins per import (#4427)", () => {
  it("a whole-file import on a held row reads the pages once", async () => {
    const h = await harness();
    await h.add(heldRow());
    const pages = h.reads();
    await h.add([signIn("alice", iso(15))]);
    expect(pages).toHaveBeenCalledTimes(1);
    expect(await h.row()).toMatch(UNSUPPORTED);
  });

  it("a streamed import reads the pages once", async () => {
    const h = await harness();
    await h.stream(heldRow());
    const pages = h.reads();
    await h.stream([signIn("alice", iso(15))]);
    expect(pages).toHaveBeenCalledTimes(1);
    expect(await h.row()).toMatch(UNSUPPORTED);
  });

  it("an MDE hunting import reads the pages once", async () => {
    const h = await harness();
    await h.add(heldRow());
    const pages = h.reads();
    await h.pipeline.importMdeHunting(
      "c1",
      JSON.stringify([
        {
          Timestamp: iso(15),
          AccountUpn: upn("alice"),
          Application: "Office 365",
          LogonType: '["interactiveUser"]',
          IPAddress: "192.0.2.20",
          ErrorCode: 0,
          ReportId: "m1",
        },
      ]),
      h.opts(),
    );
    expect(pages).toHaveBeenCalledTimes(1);
    expect(await h.row()).toMatch(UNSUPPORTED);
  });

  it("an Okta import, which has no first read, still reviews the row", async () => {
    const h = await harness();
    await h.add(heldRow());
    const pages = h.reads();
    await h.pipeline.importOkta(
      "c1",
      JSON.stringify([
        {
          uuid: guid(),
          published: iso(15),
          eventType: "user.session.start",
          outcome: { result: "SUCCESS" },
          actor: { type: "User", alternateId: upn("alice") },
          client: { ipAddress: "192.0.2.77" },
        },
      ]),
      h.opts(),
    );
    expect(pages).toHaveBeenCalledTimes(1);
    expect(await h.row()).toMatch(UNSUPPORTED);
  });
});

describe("the store changed after the first read: it is read again", () => {
  it("another upload's sign-in lands between the reads", async () => {
    const h = await harness();
    await h.add(heldRow());
    h.betweenReads(() => h.store.appendPersonSignIns("c1", [person(iso(16))], other));
    const pages = h.reads();
    await h.add([signIn("bob", iso(3))]);
    expect(pages).toHaveBeenCalledTimes(2);
    expect(await h.row()).toMatch(UNSUPPORTED);
  });

  it("another upload's sign-in lands during the first read", async () => {
    const h = await harness();
    await h.add(heldRow());
    const page = h.store.personSignInPage.bind(h.store);
    let calls = 0;
    const pages = vi.spyOn(h.store, "personSignInPage").mockImplementation(async (...args) => {
      const first = await page(...args);
      if (++calls === 1) await h.store.appendPersonSignIns("c1", [person(iso(16))], other);
      return first;
    });
    await h.add([signIn("bob", iso(3))]);
    expect(pages).toHaveBeenCalledTimes(2);
    expect(await h.row()).toMatch(UNSUPPORTED);
  });

  it("an upload is switched off between the reads", async () => {
    const h = await harness();
    await h.add(heldRow());
    await h.add([signIn("alice", iso(15))]);
    expect(await h.row()).toMatch(UNSUPPORTED);
    const batches = await h.ledger.claimBatches("c1", "u2.json");
    h.betweenReads(() => h.ledger.setBatchesActive("c1", batches, false));
    const pages = h.reads();
    await h.add([signIn("bob", iso(3))]);
    expect(pages).toHaveBeenCalledTimes(2);
    expect(await h.row()).not.toMatch(UNSUPPORTED);
  });

  it("the stamp cannot be read: the row is reviewed from a full read", async () => {
    const h = await harness();
    await h.add(heldRow());
    // The pass reads its stamp and keeps its verdicts; the review's stamp fails.
    const stamp = h.store.personSignInStamp.bind(h.store);
    const stamps = vi
      .spyOn(h.store, "personSignInStamp")
      .mockImplementationOnce(stamp)
      .mockRejectedValue(new Error("synthetic"));
    const pages = h.reads();
    await h.add([signIn("alice", iso(15))]);
    expect(stamps).toHaveBeenCalledTimes(2);
    expect(pages).toHaveBeenCalledTimes(2);
    expect(await h.row()).toMatch(UNSUPPORTED);
  });
});

describe("the stamp of the person sign-in store", () => {
  it("is empty without a database", async () => {
    const h = await harness();
    expect(await h.store.personSignInStamp("c1")).toBe("");
  });

  it("moves with every change to what a read returns, and not with settle", async () => {
    const h = await harness();
    const seen: string[] = [];
    const moved = async () => {
      const stamp = await h.store.personSignInStamp("c1");
      expect(seen).not.toContain(stamp);
      seen.push(stamp);
    };
    const first = { batch: "signin:person:u1:1", label: "u1.json" };
    const again = { batch: "signin:person:u2:1", label: "u2.json" };
    await h.store.appendPersonSignIns("c1", [person(iso(16))], first);
    await moved();
    await h.store.settle("c1", first.batch);
    expect(await h.store.personSignInStamp("c1")).toBe(seen[0]);
    // The same sign-in from a second upload: a hold, no new row.
    await h.store.appendPersonSignIns("c1", [person(iso(16))], again);
    await moved();
    // A differing copy of it.
    await h.store.appendPersonSignIns("c1", [person(iso(16), { app: "Graph" })], other);
    await moved();
    await h.store.forgetPersonSignIns("c1", again.batch);
    await moved();
    await h.ledger.setBatchesActive("c1", [first.batch], false);
    await moved();
    // Switched back on (Redo): the rows read as before, but a read in between saw them hidden.
    await h.ledger.setBatchesActive("c1", [first.batch], true);
    await moved();
    await h.store.release("c1", other.batch);
    await moved();
  });
});
