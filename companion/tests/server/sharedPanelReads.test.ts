// #3506: GET /remediation, /collect-requests and /main-source used to run their own full case load on
// every call. Collect-requests and main-source now read the shared case-open state
// (routes/caseOpenState.ts); remediation reads the overview without forensic rows or IOCs plus the
// stored forensic row count, under a read-revision check. These tests prove
// the answers are unchanged (parity against the answer computed from a plain StateStore.load), that a
// warm shared state costs them no load of their own, that an edit is never answered from the old
// state, and that /remediation reads no state at all when no boundary carries a receipt. Under the
// test runner the shared state is deep-frozen, so a handler that wrote into it would fail here.
import { describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { RemediationStore } from "../../src/analysis/remediationBoundary.js";
import { receiptIsStale } from "../../src/analysis/remediationVerify.js";
import { collectRequestsView } from "../../src/analysis/collectRequests.js";
import { computeMainSource } from "../../src/analysis/caseMainSource.js";
import { createApp } from "../../src/server.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

const CASE = "c1";
const T = "2026-06-01T00:00:00.000Z";
const at = (h: number) => new Date(Date.parse(T) + h * 3_600_000).toISOString();
const PATH = "C:\\Users\\a\\Downloads\\evil.exe";

const ev = (over: Partial<ForensicEvent>): ForensicEvent => ({
  id: "e",
  timestamp: at(1),
  description: "Process create: evil.exe",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS-042",
  sources: ["Sysmon"],
  path: PATH,
  processName: "evil.exe",
  ...over,
});

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-3506-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const remediationStore = new RemediationStore(store);
  const state = emptyState(CASE);
  state.forensicTimeline = [
    ev({ id: "f1" }),
    ev({ id: "f2", timestamp: at(2), sources: ["CrowdStrike Falcon"], importBatchId: "cs1" }),
    ev({ id: "f3", timestamp: at(3), importBatchId: "sy1" }),
  ];
  state.keyQuestions = [
    {
      id: "q_ws",
      question: "Did evil.exe run again on WS-042?",
      status: "unknown",
      answer: "",
      pointer: "",
      collect: {
        host: "WS-042",
        logSource: "Sysmon",
        windowStart: at(0),
        windowEnd: at(48),
        issuedAfterImportSeq: 1,
      },
    },
  ];
  await stateStore.save(state);
  await superTimelineStore.append(CASE, [ev({ id: "r1", timestamp: at(30), severity: "Info" })]);
  const pipeline = new AnalysisPipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    superTimelineStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  const app = createApp(store, { stateStore, superTimelineStore, remediationStore, pipeline });
  return { app, stateStore, superTimelineStore, remediationStore };
}

async function declareWithReceipt(app: Awaited<ReturnType<typeof harness>>["app"]) {
  const declared = await request(app)
    .post(`/cases/${CASE}/remediation`)
    .send({ host: "ws-042", artifact: { kind: "path", value: PATH }, remediatedAt: T, windowHours: 168 });
  expect(declared.status).toBe(201);
  const bid = declared.body.boundary.id as string;
  const verified = await request(app).post(`/cases/${CASE}/remediation/${bid}/verify`).send({});
  expect(verified.status).toBe(200);
  return bid;
}

function spyLoads(stateStore: StateStore) {
  const real = stateStore.load.bind(stateStore);
  return vi.spyOn(stateStore, "load").mockImplementation((...args) => real(...args));
}

const get = (app: Awaited<ReturnType<typeof harness>>["app"], path: string) =>
  request(app).get(`/cases/${CASE}${path}`);

describe("remediation, collect-requests and main-source read the shared case state (#3506)", () => {
  it("answer exactly what a plain full load gives", async () => {
    const { app, stateStore, superTimelineStore } = await harness();
    await declareWithReceipt(app);
    const state = await stateStore.load(CASE);
    const meta = await superTimelineStore.meta(CASE);

    const collect = await get(app, "/collect-requests");
    expect(collect.status).toBe(200);
    expect(collect.body.requests.length).toBe(1);
    expect(collect.body).toEqual({
      requests: JSON.parse(JSON.stringify(collectRequestsView(state, state.forensicTimeline))),
    });

    const main = await get(app, "/main-source");
    expect(main.status).toBe(200);
    const expected = computeMainSource(state.forensicTimeline, null);
    expect(main.body).toMatchObject({
      auto: expected.auto,
      override: null,
      effective: expected.effective,
      totalFiles: expected.totalFiles,
    });
    expect(main.body.counts.map((c: { family: string; files: number }) => [c.family, c.files])).toEqual(
      expected.counts.map((c) => [c.family, c.files]),
    );

    const rem = await get(app, "/remediation");
    expect(rem.status).toBe(200);
    const receipt = rem.body.boundaries[0].receipts[0];
    const current = {
      forensic: { rows: state.forensicTimeline.length, updatedAt: state.updatedAt ?? "" },
      super: { rows: meta.rows, generation: meta.generation },
    };
    expect(receipt.stale).toBe(receiptIsStale(receipt, current));
    expect(receipt.stale).toBe(false);
  });

  it("cost no load of their own once the shared state is warm", async () => {
    const { app, stateStore } = await harness();
    await declareWithReceipt(app);
    expect((await get(app, "/known-unknowns")).status).toBe(200); // a case-open panel warms the share
    const load = spyLoads(stateStore);
    for (const path of ["/remediation", "/collect-requests", "/main-source"])
      expect((await get(app, path)).status, path).toBe(200);
    expect(load).not.toHaveBeenCalled();
    load.mockRestore();
  });

  it("fired together after an edit, they share one load with the case-open panels", async () => {
    const { app, stateStore } = await harness();
    await declareWithReceipt(app);
    const before = await stateStore.load(CASE);
    await stateStore.save({ ...before, updatedAt: new Date().toISOString() });
    const load = spyLoads(stateStore);
    const paths = ["/known-unknowns", "/remediation", "/collect-requests", "/main-source"];
    const replies = await Promise.all(paths.map((p) => get(app, p)));
    replies.forEach((res, i) => expect(res.status, paths[i]).toBe(200));
    expect(load).toHaveBeenCalledTimes(1);
    load.mockRestore();
  });

  it("never answer an edit from the state read before it", async () => {
    const { app, stateStore } = await harness();
    await declareWithReceipt(app);
    // Warm every route on the current revision.
    expect((await get(app, "/remediation")).body.boundaries[0].receipts[0].stale).toBe(false);
    expect((await get(app, "/main-source")).body.totalFiles).toBe(3);
    expect((await get(app, "/collect-requests")).status).toBe(200);
    // A new forensic row: the receipt is stale and the file counts move.
    await stateStore.appendForensicEvents(CASE, [
      ev({ id: "f4", timestamp: at(4), sources: ["CrowdStrike Falcon"], importBatchId: "cs2" }),
    ]);
    const after = await stateStore.load(CASE);
    expect((await get(app, "/remediation")).body.boundaries[0].receipts[0].stale).toBe(true);
    const main = await get(app, "/main-source");
    expect(main.body.totalFiles).toBe(computeMainSource(after.forensicTimeline, null).totalFiles);
    expect(main.body.totalFiles).toBe(4);
    expect((await get(app, "/collect-requests")).body).toEqual({
      requests: JSON.parse(JSON.stringify(collectRequestsView(after, after.forensicTimeline))),
    });
  });

  it("/remediation reads its high-water mark without a whole-case load, cold", async () => {
    const { app, stateStore } = await harness();
    await declareWithReceipt(app);
    // A new forensic row: a fresh revision (nothing warm) and a stale receipt.
    await stateStore.appendForensicEvents(CASE, [ev({ id: "f9", timestamp: at(9) })]);
    const load = spyLoads(stateStore);
    const rem = await get(app, "/remediation");
    expect(rem.status).toBe(200);
    expect(rem.body.boundaries[0].receipts[0].stale).toBe(true);
    expect(load).not.toHaveBeenCalled();
    load.mockRestore();
    // Parity with the whole-case answer the route used to compute.
    const state = await stateStore.load(CASE);
    const overview = await stateStore.loadOverviewWithoutIocs(CASE);
    const page = await stateStore.queryForensicTimeline(CASE, { limit: 0, includeTotal: true });
    expect(page.total).toBe(state.forensicTimeline.length);
    expect(overview.updatedAt).toBe(state.updatedAt);
  });

  it("/remediation falls back to the whole case when a write lands between its two reads", async () => {
    const { app, stateStore } = await harness();
    await declareWithReceipt(app);
    const real = stateStore.loadOverviewWithoutIocs.bind(stateStore);
    const overviewSpy = vi.spyOn(stateStore, "loadOverviewWithoutIocs").mockImplementation(async (id) => {
      const overview = await real(id);
      // A forensic row arrives after the overview was read: the revision moves.
      await stateStore.appendForensicEvents(CASE, [ev({ id: "late", timestamp: at(5) })]);
      return overview;
    });
    const load = spyLoads(stateStore);
    const rem = await get(app, "/remediation");
    expect(rem.status).toBe(200);
    expect(rem.body.boundaries[0].receipts[0].stale).toBe(true);
    expect(load).toHaveBeenCalledTimes(1); // the whole-case read, as before #3506
    overviewSpy.mockRestore();
    load.mockRestore();
  });

  it("/remediation reads no case state when no boundary has a receipt", async () => {
    const { app, stateStore } = await harness();
    const load = spyLoads(stateStore);
    const overview = vi.spyOn(stateStore, "loadOverviewWithoutIocs");
    const none = await get(app, "/remediation");
    expect(none.status).toBe(200);
    expect(none.body).toEqual({ boundaries: [] });
    const declared = await request(app)
      .post(`/cases/${CASE}/remediation`)
      .send({ host: "ws-042", artifact: { kind: "path", value: PATH }, remediatedAt: T });
    expect(declared.status).toBe(201);
    const one = await get(app, "/remediation");
    expect(one.status).toBe(200);
    expect(one.body.boundaries[0].receipts).toEqual([]);
    expect(load).not.toHaveBeenCalled();
    expect(overview).not.toHaveBeenCalled();
    load.mockRestore();
    overview.mockRestore();
  });

  it("the main-source PUT still answers from a fresh read of the case", async () => {
    const { app, stateStore } = await harness();
    expect((await get(app, "/main-source")).body.totalFiles).toBe(3);
    const load = spyLoads(stateStore);
    const put = await request(app).put(`/cases/${CASE}/main-source`).send({ override: "mixed" });
    expect(put.status).toBe(200);
    expect(put.body.effective).toBe("mixed");
    expect(load).toHaveBeenCalledTimes(1);
    expect((await get(app, "/main-source")).body.override).toBe("mixed");
    load.mockRestore();
  });
});
