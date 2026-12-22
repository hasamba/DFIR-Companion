// #4029: the case-wide sync against a real case database, and the writers that raise without a settle.
import { beforeEach, describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { syncAttackerRows, type AttackerSyncDeps } from "../../src/analysis/attackerAddressSync.js";
import { withAttackerRaise } from "../../src/analysis/attackerAddressRaise.js";
import { ATTACKER_MARKED_SQL } from "../../src/analysis/caseSqliteSchema.js";
import { IocAttributionStore } from "../../src/analysis/iocAttributionStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { INVESTIGATION_DB_FILENAME, StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type Finding, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const BAD = "203.0.113.66";
const row = (id: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-05-02T10:00:00Z",
  description: `row ${id}`,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  sources: ["test"],
  srcIp: BAD,
  ...over,
});

let cases: CaseStore;
let store: StateStore;
beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-attacker-sync-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  store = new StateStore(cases);
});
const seed = (rows: ForensicEvent[]) => store.save({ ...emptyState("c1"), forensicTimeline: rows });
const sync = (addresses: string[], over: Partial<AttackerSyncDeps> = {}) =>
  syncAttackerRows(
    {
      store,
      addresses: new Set(addresses),
      leaves: () => false,
      capture: async () => true,
      malicious: async () => new Set(),
      ...over,
    },
    "c1",
  );
const byId = async () => new Map((await store.load("c1")).forensicTimeline.map((e) => [e.id, e]));

describe("attacker-address sync (#4029)", () => {
  // protects=an address written in capitals is found; fails_when=the text scan misses it;
  // no_claim=none beyond protects
  it("finds an upper-case IPv6 address", async () => {
    await seed([row("v6", { srcIp: "2001:DB8::BAD" })]);
    expect(await sync(["2001:db8::bad"])).toMatchObject({ raised: 1, changed: 1 });
  });

  // protects=a second run writes nothing; fails_when=any row version moves; no_claim=none beyond protects
  it("writes nothing the second time", async () => {
    await seed([row("a"), row("b", { srcIp: "198.51.100.9" })]);
    await sync([BAD]);
    const versions = async () => (await store.forensicRowsById("c1", ["a", "b"])).map((r) => r.version);
    const before = await versions();
    expect(await sync([BAD])).toMatchObject({ raised: 0, lowered: 0, changed: 0 });
    expect(await versions()).toEqual(before);
  });

  // protects=a row the tagger has not graded waits; fails_when=it is raised early, or not raised once
  // graded; no_claim=the import settle that passes `graded`
  it("leaves a row still waiting for the tagger until it is graded", async () => {
    await seed([row("p", { gradePending: true })]);
    expect((await sync([BAD])).raised).toBe(0);
    expect((await sync([BAD], { graded: new Set(["p"]) })).raised).toBe(1);
  });

  // protects=old cases lose the import stamp once; fails_when=the stamped row is not found by the index
  // or its High stays; no_claim=the full set of old rows (see attackerAddressRaise.test.ts)
  it("takes the old import stamp off without any label", async () => {
    const canonical = {
      schemaVersion: "1.1.0",
      event: { category: "authentication", type: "sign-in" },
      time: {
        observed: "",
        normalized: "",
        timezone: "UTC",
        precision: "second",
        clockConfidence: "recorded",
      },
      evidence: { rawRecords: [{ source: "t", locator: "record:0" }] },
      producer: { importer: "m365", parserVersion: "1", mappingVersion: "1" },
      fieldProvenance: {},
      entraAppSignIn: { spId: "s", appId: "a", ip: BAD, keyId: "k", attackerLabelled: true, raised: "High" },
    } as unknown as ForensicEvent["canonical"];
    await seed([row("old", { severity: "High", srcIp: undefined, canonical })]);
    expect(await sync([])).toMatchObject({ lowered: 1 });
    expect((await byId()).get("old")?.severity).toBe("Medium");
    expect((await sync([])).changed).toBe(0);
  });

  // protects=with no label no payload is read; fails_when=the marked rows are found by a scan;
  // no_claim=the time it takes on a large case (measured separately)
  it("finds the marked rows from their partial index", async () => {
    await seed([row("a")]);
    await sync([BAD]);
    const db = new (loadDatabaseSync())(join(cases.stateDir("c1"), INVESTIGATION_DB_FILENAME));
    try {
      const plan = db.prepare(`EXPLAIN QUERY PLAN ${ATTACKER_MARKED_SQL}`).all() as { detail: string }[];
      expect(plan.map((p) => p.detail).join()).toContain("entities_attacker_raise_idx");
    } finally {
      db.close();
    }
  });
});

describe("writers with no import settle behind them (#4029)", () => {
  // protects=a promoted raw row is raised at once, and the raw record keeps its own grade;
  // fails_when=the promotion lands unraised; no_claim=which button promotes
  it("raises a row a promotion brings in", async () => {
    const labels = new IocAttributionStore(cases);
    await labels.set("c1", BAD, "attacker", "a");
    const superTimelineStore = new SuperTimelineStore(cases);
    await superTimelineStore.append("c1", [row("raw", { severity: "Medium" })]);
    const pipeline = new AnalysisPipeline({
      stateStore: store,
      superTimelineStore,
      iocAttributionStore: labels,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    await pipeline.promoteSuperTimelineWithOutcome("c1", [row("raw", { severity: "Medium" })], {
      importedAt: "2026-05-03T00:00:00Z",
      intent: "manual",
    });
    expect((await byId()).get("raw")).toMatchObject({ severity: "High", attackerRaise: { from: "Medium" } });
    expect((await superTimelineStore.get("c1", "raw"))?.severity).toBe("Medium");
  });

  // protects=the batched import grades with the label before its own gate; fails_when=the sink gives rows
  // back unraised or out of order; no_claim=the batched driver itself (importVeloStream.test.ts)
  it("gives the batched import a grader that reads the labels", async () => {
    const labels = new IocAttributionStore(cases);
    await labels.set("c1", BAD, "attacker", "a");
    const sink = buildBulkImportSink({
      stateStore: store,
      superTimelineStore: new SuperTimelineStore(cases),
      iocAttributionStore: labels,
      log: () => {},
    })!;
    const raise = await sink.openAttackerRaise!("c1");
    expect(raise([row("a"), row("b", { srcIp: undefined })]).map((e) => e.severity)).toEqual(["High", "Low"]);
  });

  // protects=nothing raised reaches the raw record; fails_when=append keeps the raise; no_claim=none
  it("stores a raised row in the raw record at its own grade", async () => {
    const raw = new SuperTimelineStore(cases);
    await raw.append("c1", [withAttackerRaise(row("a"), new Set([BAD]))]);
    expect(await raw.get("c1", "a")).toMatchObject({ severity: "Low", description: "row a" });
  });

  // protects=a label set while the model is thinking still holds, and the model's restated High is not a
  // grade; fails_when=the finished run writes the row unraised or lifts its own grade; no_claim=a real
  // model: a fake provider returns a fixed answer
  it("keeps a label set while a synthesis is running", async () => {
    const labels = new IocAttributionStore(cases);
    await seed([row("a"), row("h", { severity: "High", srcIp: undefined })]);
    const answer = (e: ForensicEvent) =>
      JSON.stringify({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        attackerPath: "p",
        summary: "s",
        forensicEvents: [e],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
      });
    const pipeline = new AnalysisPipeline({
      stateStore: store,
      iocAttributionStore: labels,
      provider: {
        name: "fake",
        model: "fake",
        analyze: async () => {
          await labels.set("c1", BAD, "attacker", "a");
          await sync([BAD]);
          return { rawText: answer((await byId()).get("a")!) };
        },
      },
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    await pipeline.synthesize("c1");
    expect((await byId()).get("a")).toMatchObject({ severity: "High", attackerRaise: { from: "Low" } });
    await sync([]);
    expect((await byId()).get("a")).toMatchObject({ severity: "Low", description: "row a" });
  });

  // protects=the automatic finding a raised row earned goes with the label; fails_when=it outlives the
  // next synthesis, or was never made; no_claim=findings a model wrote (they are the model's to revise)
  it("drops the automatic finding of a raised row at the next synthesis after the label is removed", async () => {
    const labels = new IocAttributionStore(cases);
    await labels.set("c1", BAD, "attacker", "a");
    await seed([row("a"), row("h", { severity: "High", srcIp: undefined, description: "other alert" })]);
    await sync([BAD]);
    const rawText = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "p",
      summary: "s",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    const pipeline = new AnalysisPipeline({
      stateStore: store,
      iocAttributionStore: labels,
      provider: { name: "fake", model: "fake", analyze: async () => ({ rawText }) },
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    const citing = async () =>
      (await store.load("c1")).findings.filter((f) => f.relatedEventIds?.includes("a")).map((f) => f.id);
    await pipeline.synthesize("c1");
    expect(await citing()).toEqual([expect.stringMatching(/^f-auto-/)]);
    await labels.set("c1", BAD, null, "a");
    await sync([]);
    await pipeline.synthesize("c1");
    expect(await citing()).toEqual([]);
  });

  // protects=the same when no row is left at all; fails_when=the early stop on an empty timeline keeps the
  // automatic finding, or takes one the analyst dismissed or wrote; no_claim=none beyond protects
  it("drops it too when removing the label leaves no row", async () => {
    const finding = (id: string, status: Finding["status"]): Finding => ({
      id,
      severity: "High",
      title: id,
      description: "d",
      relatedIocs: [],
      mitreTechniques: [],
      sourceScreenshots: [],
      firstSeen: "",
      lastUpdated: "",
      status,
    });
    const findings = [finding("f-auto-a", "open"), finding("f-auto-b", "dismissed"), finding("f1", "open")];
    await store.save({ ...emptyState("c1"), findings });
    const pipeline = new AnalysisPipeline({
      stateStore: store,
      provider: { name: "fake", model: "fake", analyze: () => Promise.reject(new Error("no call")) },
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    await pipeline.synthesize("c1", { dryRun: true });
    expect((await store.load("c1")).findings).toHaveLength(3);
    await pipeline.synthesize("c1");
    expect((await store.load("c1")).findings.map((f) => f.id)).toEqual(["f-auto-b", "f1"]);
  });
});
