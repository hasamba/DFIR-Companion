// #4386 — the person sign-in record through the real importers: kept past the spray retention, filled
// by a re-import of an older case, hidden by Undo, the same from a streamed import.
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { CaseStore } from "../../src/storage/caseStore.js";
import { INVESTIGATION_DB_FILENAME, StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { releaseInterruptedSignIns } from "../../src/analysis/ingest/signInAttempt.js";

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-person-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const store = new AuthObservationStore(cases, 168);
  const records = new CloudRecordStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    authObservationStore: store,
    cloudRecordStore: records,
    superTimelineStore: new SuperTimelineStore(cases),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const rows = async () => (await store.personSignInPage("c1")).signIns;
  const switchUpload = async (label: string, active: boolean, batches?: string[]) => {
    const claimed = batches ?? (await records.claimBatches("c1", label));
    await records.setBatchesActive("c1", claimed, active);
    return claimed;
  };
  const write = async (name: string, body: string) => {
    await writeFile(join(root, name), body);
    return join(root, name);
  };
  // An older case: the logs are imported, the record does not exist yet.
  const forgetPeople = () => {
    const db = new DatabaseSync(join(cases.stateDir("c1"), INVESTIGATION_DB_FILENAME));
    db.exec("DELETE FROM entities WHERE kind IN ('personSignIn', 'personSignInHold')");
    db.close();
  };
  return { pipeline, store, stateStore, rows, switchUpload, write, forgetPeople };
}

const opts = (p: string) => ({ label: `${p}.json`, idPrefix: p, importedAt: "2026-12-30T00:00:00Z" });
const signIn = (n: number, day: number, user = "alice", errorCode = 0) => ({
  id: `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`,
  createdDateTime: `2026-12-${String(day).padStart(2, "0")}T09:00:00Z`,
  userPrincipalName: `${user}@acme.example`,
  appDisplayName: "Office 365 Exchange Online",
  ipAddress: "192.0.2.10",
  resourceTenantId: "00000000-0000-4000-8000-00000000000a",
  status: { errorCode },
  location: { countryOrRegion: "US" },
});
const month = [signIn(1, 1), signIn(2, 15), signIn(3, 29), signIn(4, 29, "bob", 50126)];
const body = JSON.stringify(month);
const awsBody = JSON.stringify({
  Records: [1, 2].map((n) => ({
    eventID: `aws-${n}`,
    eventTime: `2026-12-0${n}T09:00:00Z`,
    eventSource: "signin.amazonaws.com",
    eventName: "ConsoleLogin",
    sourceIPAddress: "192.0.2.11",
    userIdentity: { type: "IAMUser", arn: "arn:aws:iam::111122223333:user/alice" },
    responseElements: { ConsoleLogin: "Success" },
  })),
});

describe("person sign-in record through import (#4386)", () => {
  it("keeps every success, past the 7-day spray retention, and never a failure", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", body, opts("m1"));
    expect((await h.rows()).map((r) => r.timestamp.slice(8, 10))).toEqual(["01", "15", "29"]);
  });

  it("a second import adds nothing", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", body, opts("m1"));
    await h.pipeline.importM365("c1", body, opts("m2"));
    expect(await h.rows()).toHaveLength(3);
  });

  it("a re-import fills an older case, and stays after the start-up check", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", body, opts("m1"));
    h.forgetPeople();
    await h.pipeline.importM365("c1", body, opts("m2"));
    await releaseInterruptedSignIns(
      { opts: { authObservationStore: h.store, stateStore: h.stateStore } },
      "c1",
    );
    expect(await h.rows()).toHaveLength(3);
    expect(await h.store.pending("c1")).toEqual([]);
  });

  it("a streamed re-import fills an older case too", async () => {
    const h = await harness();
    const path = await h.write("s.json", body);
    await h.pipeline.importCloudFile("c1", "m365", path, opts("m1"));
    expect(await h.rows()).toHaveLength(3);
    h.forgetPeople();
    await h.pipeline.importCloudFile("c1", "m365", path, opts("m2"));
    expect(await h.rows()).toHaveLength(3);
    expect(await h.store.pending("c1")).toEqual([]);
  });

  it("streamed and whole-file imports store the same rows", async () => {
    for (const [kind, text] of [
      ["m365", body],
      ["aws", awsBody],
    ] as const) {
      const whole = await harness();
      if (kind === "m365") await whole.pipeline.importM365("c1", text, opts("m1"));
      else await whole.pipeline.importAws("c1", text, opts("m1"));
      const streamed = await harness();
      await streamed.pipeline.importCloudFile("c1", kind, await streamed.write("s.json", text), opts("m1"));
      expect(await streamed.rows()).toEqual(await whole.rows());
      expect((await whole.rows()).length).toBeGreaterThan(0);
    }
  });

  // A re-import that brings nothing must not become an Undo step of its own, nor keep the rows alive.
  it("a re-import that brings nothing claims no batch", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", body, opts("m1"));
    await h.pipeline.importM365("c1", body, opts("m2"));
    expect(await h.switchUpload("m2.json", false)).toEqual([]);
    await h.switchUpload("m1.json", false);
    expect(await h.rows()).toEqual([]);
  });

  it("the same file imported again after Undo counts again, and can be undone again", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", body, opts("m1"));
    await h.switchUpload("m1.json", false);
    await h.pipeline.importM365("c1", body, opts("m2"));
    expect(await h.rows()).toHaveLength(3);
    await h.switchUpload("m2.json", false);
    expect(await h.rows()).toEqual([]);
  });

  it("Undo hides an upload's sign-ins and Redo shows them", async () => {
    const h = await harness();
    await h.pipeline.importAws("c1", awsBody, opts("a1"));
    await h.pipeline.importM365("c1", body, opts("m1"));
    const batches = await h.switchUpload("a1.json", false);
    expect(new Set((await h.rows()).map((r) => r.provider))).toEqual(new Set(["entra"]));
    expect(await h.store.personSignInCount("c1")).toBe(3);
    await h.switchUpload("a1.json", true, batches);
    expect(await h.rows()).toHaveLength(5);
  });

  it("keeps a sign-in another upload still states", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", body, opts("m1"));
    await h.pipeline.importM365("c1", JSON.stringify([...month, signIn(9, 30)]), opts("m2"));
    await h.switchUpload("m1.json", false);
    expect(await h.rows()).toHaveLength(4);
    await h.switchUpload("m2.json", false);
    expect(await h.rows()).toEqual([]);
  });

  it("Okta, Google Workspace and Defender hunting imports feed the record", async () => {
    const h = await harness();
    await h.pipeline.importOkta(
      "c1",
      JSON.stringify([
        {
          uuid: "o1",
          published: "2026-12-06T10:00:00Z",
          eventType: "user.session.start",
          outcome: { result: "SUCCESS" },
          actor: { alternateId: "alice@acme.example" },
          client: { ipAddress: "192.0.2.9" },
        },
      ]),
      opts("o1"),
    );
    await h.pipeline.importGoogleWorkspace(
      "c1",
      JSON.stringify([
        {
          kind: "admin#reports#activity",
          id: { time: "2026-12-06T11:00:00Z", applicationName: "login", uniqueQualifier: "g1" },
          actor: { email: "alice@acme.example" },
          ipAddress: "192.0.2.10",
          events: [{ type: "login", name: "login_success" }],
        },
      ]),
      opts("g1"),
    );
    await h.pipeline.importMdeHunting(
      "c1",
      JSON.stringify([
        {
          Timestamp: "2026-12-06T12:00:00Z",
          AccountUpn: "alice@acme.example",
          Application: "Office 365",
          LogonType: '["interactiveUser"]',
          IPAddress: "203.0.113.20",
          ErrorCode: 0,
          Country: "DE",
          Latitude: "52.52",
          Longitude: "13.4",
          ReportId: "m1",
        },
      ]),
      opts("h1"),
    );
    expect((await h.rows()).map((r) => r.provider)).toEqual(["okta", "gws", "mde"]);
  });
});

// Two exports of one sign-in that differ: what a row shows comes from the uploads still on.
describe("two differing copies of one sign-in (#4386)", () => {
  const rich = { ...signIn(1, 1), autonomousSystemNumber: 64496 };
  const sparse = { ...signIn(1, 1), location: undefined };
  const load = async (order: unknown[]) => {
    const h = await harness();
    for (const [i, record] of order.entries())
      await h.pipeline.importM365("c1", JSON.stringify([record]), opts(`m${i + 1}`));
    return h;
  };

  it("shows the same merged row whichever upload came first", async () => {
    const a = await (await load([sparse, rich])).rows();
    const b = await (await load([rich, sparse])).rows();
    expect(a).toEqual(b);
    expect(a).toHaveLength(1);
    expect([a[0].country, a[0].asn]).toEqual(["US", "AS64496"]);
  });

  it.each([
    ["sparse, then rich", [sparse, rich], 0],
    ["rich, then sparse", [rich, sparse], 1],
  ])("%s: Undo of either upload leaves only the other's fields", async (_name, order, sparseAt) => {
    const h = await load(order);
    const sparseFile = `m${sparseAt + 1}.json`;
    const richFile = `m${2 - sparseAt}.json`;
    const off = await h.switchUpload(richFile, false);
    expect((await h.rows()).map((r) => r.country)).toEqual([undefined]);
    await h.switchUpload(richFile, true, off);
    expect((await h.rows())[0].country).toBe("US");
    const offSparse = await h.switchUpload(sparseFile, false);
    expect((await h.rows())[0].asn).toBe("AS64496");
    await h.switchUpload(sparseFile, true, offSparse);
    expect(await h.rows()).toHaveLength(1);
  });

  it("merges two differing copies inside one file", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", JSON.stringify([sparse, rich]), opts("m1"));
    expect((await h.rows()).map((r) => r.country)).toEqual(["US"]);
  });
});
