// #4063 — the sign-in store's per-upload holds: what Undo hides, what stays, and what retention does.
import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { INVESTIGATION_DB_FILENAME, StateStore } from "../../src/analysis/stateStore.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { AuthObservationStore, type StoredAuthObservation } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { releaseInterruptedSignIns } from "../../src/analysis/ingest/signInAttempt.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";

const HOUR = 3_600_000;
const BASE = Date.parse("2026-06-10T10:00:00Z");

const obs = (at: number, over: Partial<StoredAuthObservation> = {}): StoredAuthObservation => ({
  timestamp: new Date(BASE + at * 60_000).toISOString(),
  account: "user-a@example.com",
  sourceIp: "203.0.113.7",
  hostOrTenant: "tenant-a",
  outcome: "failed",
  locator: `record:${at}`,
  importer: "m365",
  importBatch: "m1",
  ...over,
});

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-signin-undo-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const store = new AuthObservationStore(cases, 168);
  const records = new CloudRecordStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore: new StateStore(cases),
    authObservationStore: store,
    cloudRecordStore: records,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const switchUpload = async (label: string, active: boolean) =>
    records.setBatchesActive("c1", await records.claimBatches("c1", label), active);
  const times = async () => (await store.queryPage("c1", {})).observations.map((o) => o.timestamp);
  const repruneNow = () =>
    (store as unknown as { lastPrunedAtMs: Map<string, number> }).lastPrunedAtMs.clear();
  return { cases, store, records, pipeline, switchUpload, times, repruneNow };
}
const up = (id: string) => ({ batch: `signin:${id}`, label: `${id}.json` });

describe("sign-in store holds (#4063)", () => {
  it("hides a held sign-in from both readers only when every holder is undone", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(1), obs(2)], up("a"));
    await h.store.append("c1", [obs(2), obs(3)], up("b"));
    await h.records.setBatchesActive("c1", ["signin:a"], false);
    expect(await h.times()).toEqual([obs(2).timestamp, obs(3).timestamp]);
    const window = await h.store.queryWindow("c1", obs(0).timestamp, { sprayOnly: true });
    expect(window.observations).toHaveLength(2);
    await h.records.setBatchesActive("c1", ["signin:b"], false);
    expect(await h.times()).toEqual([]);
    await h.records.setBatchesActive("c1", ["signin:a"], true);
    expect(await h.times()).toEqual([obs(1).timestamp, obs(2).timestamp]);
  });

  it("returns the remaining holder's own copy of a sign-in", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(1, { recordId: "r1", locator: "record:0" })], up("a"));
    await h.store.append("c1", [obs(1, { recordId: "r1", locator: "record:9", importBatch: "m2" })], up("b"));
    await h.records.setBatchesActive("c1", ["signin:a"], false);
    const [left] = (await h.store.queryPage("c1", {})).observations;
    expect([left.locator, left.importBatch]).toEqual(["record:9", "m2"]);
  });

  it("never hides a sign-in stored before uploads were recorded", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(1)]);
    await h.store.append("c1", [obs(1)], up("b"));
    await h.records.setBatchesActive("c1", ["signin:b"], false);
    expect(await h.times()).toEqual([obs(1).timestamp]);
  });

  it("a shared copy only adds a holder to a sign-in already recorded per upload", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(1)], up("a"));
    await h.store.append("c1", [], { ...up("b"), shared: [obs(1), obs(2)] });
    expect(await h.times()).toEqual([obs(1).timestamp]);
    await h.records.setBatchesActive("c1", ["signin:a"], false);
    expect(await h.times()).toEqual([obs(1).timestamp]);
  });

  it("an undone upload does not prune the sign-ins that stay", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(0)], up("a"));
    await h.store.append("c1", [obs((100 * HOUR) / 60_000)], up("late"));
    await h.records.setBatchesActive("c1", ["signin:late"], false);
    h.repruneNow();
    await h.store.append("c1", [obs((-80 * HOUR) / 60_000)], up("c"));
    h.repruneNow();
    await h.store.append("c1", [obs(1)], up("d"));
    expect(await h.times()).toContain(obs((-80 * HOUR) / 60_000).timestamp);
    const all = await h.store.queryPage("c1", { includeUndone: true });
    expect(all.observations.map((o) => o.timestamp)).toContain(obs((100 * HOUR) / 60_000).timestamp);
  });

  it("a pruned sign-in's old holder does not keep its replacement visible", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(0, { recordId: "r1" })], up("a"));
    await h.store.append("c1", [obs((200 * HOUR) / 60_000)], up("b"));
    h.repruneNow();
    await h.store.append("c1", [obs(0, { recordId: "r1", locator: "record:9" })], up("c"));
    await h.records.setBatchesActive("c1", ["signin:c"], false);
    expect(await h.times()).toEqual([obs((200 * HOUR) / 60_000).timestamp]);
  });

  it("filters on the remaining holder's copy, not the undone one", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(1, { recordId: "r1", outcome: "interrupted" })], up("a"));
    await h.store.append("c1", [obs(1, { recordId: "r1", account: "user-b@example.com" })], up("b"));
    await h.records.setBatchesActive("c1", ["signin:a"], false);
    const window = await h.store.queryWindow("c1", obs(0).timestamp, { sprayOnly: true });
    expect(window.observations).toHaveLength(1);
    const page = await h.store.queryPage("c1", { account: "user-b@example.com" });
    expect(page.observations).toHaveLength(1);
    expect((await h.store.queryPage("c1", { account: "user-a@example.com" })).observations).toEqual([]);
  });

  // #4070: a later upload's dates set older sign-ins aside; Undo of that upload brings them back.
  const DAY = (24 * HOUR) / 60_000;
  const pushOut = async (h: Awaited<ReturnType<typeof harness>>) => {
    await h.store.append("c1", [obs(0, { recordId: "r1" }), obs(1)], up("a"));
    await h.store.append("c1", [obs(40 * DAY)], up("late"));
    h.repruneNow();
    await h.store.append("c1", [obs(2)], up("c"));
  };

  it("Undo brings back the sign-ins a later upload pushed out, and Redo drops them again", async () => {
    const h = await harness();
    await pushOut(h);
    expect(await h.times()).toEqual([obs(2).timestamp, obs(40 * DAY).timestamp]);
    await h.records.setBatchesActive("c1", ["signin:c"], false);
    expect(await h.times()).toEqual([obs(40 * DAY).timestamp]);
    await h.records.setBatchesActive("c1", ["signin:late"], false);
    expect(await h.times()).toEqual([obs(0).timestamp, obs(1).timestamp]);
    const window = await h.store.queryWindow("c1", obs(0).timestamp, { sprayOnly: true });
    expect(window.observations).toHaveLength(2);
    await h.records.setBatchesActive("c1", ["signin:late"], true);
    expect(await h.times()).toEqual([obs(40 * DAY).timestamp]);
  });

  it("keeps a sign-in set aside while another upload still keeps it outside the window", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(0)], up("a"));
    await h.store.append("c1", [obs(30 * DAY)], up("b"));
    h.repruneNow();
    await h.store.append("c1", [obs(40 * DAY)], up("late"));
    await h.records.setBatchesActive("c1", ["signin:late"], false);
    expect(await h.times()).toEqual([obs(30 * DAY).timestamp]);
  });

  it("a set-aside sign-in imported again is stored once and survives Undo of the first upload", async () => {
    const h = await harness();
    await pushOut(h);
    h.repruneNow();
    await h.store.append("c1", [obs(0, { recordId: "r1", locator: "record:9" })], up("d"));
    await h.store.append("c1", [], { ...up("e"), shared: [obs(1)] });
    await h.records.setBatchesActive("c1", ["signin:late", "signin:a"], false);
    expect(await h.times()).toEqual([obs(0).timestamp, obs(1).timestamp, obs(2).timestamp]);
    const [first] = (await h.store.queryPage("c1", {})).observations;
    expect(first.locator).toBe("record:9");
  });

  it("appends after sign-ins were set aside and restored", async () => {
    const h = await harness();
    await pushOut(h);
    await h.records.setBatchesActive("c1", ["signin:late"], false);
    await h.store.append("c1", [obs(3), obs(4)], up("f"));
    h.repruneNow();
    await h.store.append("c1", [obs(50 * DAY)], up("g"));
    h.repruneNow();
    await h.store.append("c1", [obs(50 * DAY + 1)], up("h"));
    await h.records.setBatchesActive("c1", ["signin:h", "signin:g"], false);
    expect(await h.times()).toEqual([0, 1, 2, 3, 4].map((at) => obs(at).timestamp));
  });

  // An older release does not know the set-aside kind and stores the sign-in a second time.
  it("never restores a second copy of a sign-in an older release stored again", async () => {
    const h = await harness();
    await pushOut(h);
    const db = new DatabaseSync(join(h.cases.stateDir("c1"), INVESTIGATION_DB_FILENAME));
    db.exec(
      "INSERT INTO entities(kind, entity_id, ordinal, timestamp, timestamp_ms, payload) " +
        "SELECT 'authObservation', entity_id, 1000000 + row_id, timestamp, timestamp_ms, payload " +
        "FROM entities WHERE kind='authObservationAged'",
    );
    db.close();
    await h.records.setBatchesActive("c1", ["signin:c", "signin:late"], false);
    expect(await h.times()).toEqual([obs(0).timestamp, obs(1).timestamp]);
  });

  it("releases at start-up an attempt that stopped before its merge, and no other", async () => {
    const h = await harness();
    await h.store.append("c1", [obs(1)], { ...up("dead"), pending: true });
    await h.store.append("c1", [obs(2)], up("landed"));
    await releaseInterruptedSignIns(
      { opts: { authObservationStore: h.store, stateStore: new StateStore(h.cases) } },
      "c1",
    );
    expect(await h.times()).toEqual([obs(2).timestamp]);
    expect(await h.store.pending("c1")).toEqual([]);
  });

  it("leaves a finished import's sign-ins alone at start-up", async () => {
    const h = await harness();
    await h.pipeline.importM365("c1", JSON.stringify(signIns(0)), opts("ok"));
    expect(await h.store.pending("c1")).toEqual([]);
    expect(await h.times()).toHaveLength(3);
  });

  const signIns = (from: number) =>
    [0, 1, 2].map((i) => ({
      id: `00000000-0000-4000-9000-${String(from + i).padStart(12, "0")}`,
      createdDateTime: new Date(BASE + (from + i) * 60_000).toISOString(),
      userPrincipalName: "user-a@example.com",
      ipAddress: "203.0.113.7",
      appDisplayName: "Azure CLI",
      resourceTenantId: "tenant-a",
      status: { errorCode: 50126 },
    }));
  const opts = (id: string) => ({
    label: `${id}.json`,
    idPrefix: id,
    importedAt: "2026-06-12T00:00:00Z",
  });
  const stream = async (h: Awaited<ReturnType<typeof harness>>, id: string, records: unknown[]) => {
    const path = join(await mkdtemp(join(tmpdir(), "dfir-signin-file-")), `${id}.json`);
    await writeFile(path, JSON.stringify(records));
    await h.pipeline.importCloudFile("c1", "m365", path, { ...opts(id), batchRecords: 2 });
  };

  it("forgets and restores a streamed upload's sign-ins, shared ones included", async () => {
    const h = await harness();
    await stream(h, "s1", signIns(0));
    await stream(h, "s2", [...signIns(0), ...signIns(10)]);
    expect(await h.times()).toHaveLength(6);
    // An undo checkpoint keeps the batches it claimed, so Redo switches the same ones back on.
    const second = await h.records.claimBatches("c1", "s2.json");
    await h.records.setBatchesActive("c1", second, false);
    expect(await h.times()).toHaveLength(3);
    await h.switchUpload("s1.json", false);
    expect(await h.times()).toEqual([]);
    await h.records.setBatchesActive("c1", second, true);
    expect(await h.times()).toHaveLength(6);
  });

  it("a streamed pure re-upload holds nothing", async () => {
    const h = await harness();
    await stream(h, "s1", signIns(0));
    await stream(h, "s2", signIns(0));
    expect(await h.records.claimBatches("c1", "s2.json")).toEqual([]);
    await h.switchUpload("s1.json", false);
    expect(await h.times()).toEqual([]);
  });

  it.each(["whole-file", "streamed"])("a cancelled %s import leaves no sign-ins behind", async (path) => {
    const h = await harness();
    const cancel = new AbortController();
    const append = h.store.append.bind(h.store);
    h.store.append = async (...args) => {
      const added = await append(...args);
      cancel.abort();
      return added;
    };
    const run =
      path === "streamed"
        ? (async () => {
            const file = join(await mkdtemp(join(tmpdir(), "dfir-signin-file-")), "x.json");
            await writeFile(file, JSON.stringify(signIns(0)));
            await h.pipeline.importCloudFile("c1", "m365", file, {
              ...opts("x"),
              batchRecords: 1,
              signal: cancel.signal,
            });
          })()
        : h.pipeline.importM365("c1", JSON.stringify(signIns(0)), { ...opts("x"), signal: cancel.signal });
    await expect(run).rejects.toThrow();
    expect(await h.times()).toEqual([]);
  });
});
