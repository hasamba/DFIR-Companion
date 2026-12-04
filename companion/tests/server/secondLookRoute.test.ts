import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { resetLimiters } from "../../src/http/rateLimiter.js";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { MockProvider } from "../../src/providers/provider.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { ScopeStore } from "../../src/analysis/scope.js";
import { caseOpenState } from "../../src/routes/caseOpenState.js";
import { secondLookPreviewKey } from "../../src/analysis/ai/secondLookPreviewCache.js";

// The second look at the route (#1554). It stopped being the tail of every synthesis and became a
// button, so the properties worth pinning here are the ones only the route can show: the preview
// changes nothing, the default run re-synthesizes, the opt-out promotes without re-synthesizing,
// and an install with no raw record says so instead of reporting an empty sweep as a success.

const ev = (id: string, timestamp: string, description: string): ForensicEvent => ({
  id,
  timestamp,
  description,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

// A schema-valid synthesis delta whose evidenceRequest names the keyword only the raw row carries.
const DELTA = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  forensicEvents: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "s",
  evidenceRequests: [{ keywords: ["rsync"], reason: "rows the prompt did not show" }],
});

async function harness(opts: { withSuperTimeline?: boolean; superRows?: ForensicEvent[] } = {}) {
  const withSuper = opts.withSuperTimeline !== false;
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-secondlook-route-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  const stateStore = new StateStore(store);
  const seeded = emptyState("c1");
  seeded.forensicTimeline.push(
    ev("e1", "2026-05-20T09:00:00.000Z", "powershell -enc"),
    ev("e2", "2026-05-20T11:00:00.000Z", "net use"),
  );
  await stateStore.save(seeded);

  const superTimelineStore = new SuperTimelineStore(store);
  await superTimelineStore.append(
    "c1",
    opts.superRows ?? [
      ev("rawhit", "2026-05-20T10:00:00.000Z", "rsync -a /data nfs-01:/backup archive.zip"),
      ev("rawmiss", "2026-05-20T10:05:00.000Z", "unrelated noise"),
    ],
  );

  const provider = new MockProvider("mock", DELTA);
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
  });
  // The route gates on the APP's super-timeline option, the way the Jev review does — omitting it
  // is how an install without a raw record is modelled here.
  const app = createApp(store, {
    pipeline,
    stateStore,
    aiConfigured: true,
    activityLogStore: new ActivityLogStore(store),
    ...(withSuper ? { superTimelineStore } : {}),
  });
  return { app, stateStore, store, synthMetaStore: new SynthMetaStore(store), superTimelineStore };
}

/**
 * The same case, seeded by one real synthesis, then served by an app whose pipeline has NO AI
 * provider — an install where the analyst turned AI off after the first synthesis.
 */
async function aiOffHarness() {
  const h = await harness();
  await seedSynthesis(h.app);
  const pipeline = buildRuntimePipeline({
    stateStore: h.stateStore,
    store: h.store,
    imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
  });
  const app = createApp(h.store, {
    pipeline,
    stateStore: h.stateStore,
    aiConfigured: false,
    activityLogStore: new ActivityLogStore(h.store),
    superTimelineStore: h.superTimelineStore,
  });
  return { ...h, app };
}

/** One synthesis, so the model's own evidence request is on the synth-meta for the button to read. */
async function seedSynthesis(app: Awaited<ReturnType<typeof harness>>["app"]): Promise<void> {
  const res = await request(app).post("/cases/c1/synthesize").send({});
  expect(res.status).toBe(200);
}

describe("GET /cases/:id/second-look/preview", () => {
  it("counts the sweep without promoting anything", async () => {
    const { app, stateStore } = await harness();
    await seedSynthesis(app);

    const res = await request(app).get("/cases/c1/second-look/preview");
    expect(res.status).toBe(200);
    expect(res.body.configured).toBe(true);
    expect(res.body.modelRequests).toBe(1);
    expect(res.body.requests).toBe(1);
    expect(res.body.wouldPromote).toBe(1);
    expect(res.body.leads).toEqual([]);
    expect(res.body.truncated).toBe(false);
    expect(res.body.shapeHeld).toBe(0);

    // A preview that writes is not a preview.
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline.map((e) => e.id).sort()).toEqual(["e1", "e2"]);
  });

  // #3290: the sweep read one 500-row page of the window — the EARLIEST rows — so a match later in a
  // busy window was never seen: the request became a false collection lead and nothing was promoted.
  it("searches the whole window, not just its first page of rows", async () => {
    const { app, superTimelineStore } = await harness();
    // 700 rows earlier than `rawhit` (10:00), all inside the derived 09:00–11:00 window.
    const noise = Array.from({ length: 700 }, (_, i) =>
      ev(
        `noise${i}`,
        new Date(Date.parse("2026-05-20T09:00:00.000Z") + i * 1000).toISOString(),
        "svchost heartbeat",
      ),
    );
    await superTimelineStore.append("c1", noise);
    await seedSynthesis(app);

    const res = await request(app).get("/cases/c1/second-look/preview");
    expect(res.status).toBe(200);
    expect(res.body.wouldPromote).toBe(1);
    expect(res.body.leads).toEqual([]);
    expect(res.body.searchedRows).toBe(res.body.windowRows);
    expect(res.body.windowRows).toBeGreaterThanOrEqual(702);
  });

  it("answers 404 for a case that does not exist", async () => {
    const { app } = await harness();
    const res = await request(app).get("/cases/nope/second-look/preview");
    expect(res.status).toBe(404);
  });

  it("answers 501 with a reason when the super-timeline is not configured", async () => {
    const { app } = await harness({ withSuperTimeline: false });
    const res = await request(app).get("/cases/c1/second-look/preview");
    expect(res.status).toBe(501);
    expect(res.body.error).toMatch(/super-timeline/i);
  });
});

describe("POST /cases/:id/second-look", () => {
  it("promotes and re-synthesizes by default", async () => {
    const { app, stateStore, synthMetaStore } = await harness();
    await seedSynthesis(app);

    const res = await request(app).post("/cases/c1/second-look").send({});
    expect(res.status).toBe(200);
    expect(res.body.promoted).toBe(1);
    expect(res.body.resynthesized).toBe(true);
    expect(res.body.summary).toContain("promoted");
    expect(res.body.truncated).toBe(false);
    expect(res.body.shapeCapped).toBe(0);

    const after = await stateStore.load("c1");
    const promoted = after.forensicTimeline.find((e) => e.id === "rawhit");
    expect(promoted).toBeDefined();
    expect(promoted!.provenance?.some((p) => p.startsWith("[second-look:"))).toBe(true);
    expect(after.forensicTimeline.some((e) => e.id === "rawmiss")).toBe(false);

    // Recorded AFTER the re-synthesis, which rewrites this document wholesale.
    expect((await synthMetaStore.load("c1")).secondLook?.promoted).toBe(1);
  });

  // #3290: a row written into the raw timeline while the sweep pages through it can land behind the
  // cursor — here a backdated match. The read then never sees it, yet used to count the first page's
  // total as the whole window and report the request as a blind spot searched in full.
  it("says the search was incomplete when the raw timeline changed during it", async () => {
    const { app, superTimelineStore, synthMetaStore } = await harness({
      superRows: [
        ev("noise1", "2026-05-20T10:05:00.000Z", "unrelated noise"),
        ev("noise2", "2026-05-20T10:06:00.000Z", "more unrelated noise"),
      ],
    });
    await seedSynthesis(app);
    const original = SuperTimelineStore.prototype.windowPage;
    let wrote = false;
    const reads = vi.spyOn(SuperTimelineStore.prototype, "windowPage").mockImplementation(async function (
      this: SuperTimelineStore,
      caseId,
      q,
    ) {
      const page = await original.call(this, caseId, { ...q, limit: 1 }); // one row a page
      if (!wrote) {
        wrote = true; // an import lands between pages, with a row earlier than the cursor
        await superTimelineStore.append("c1", [
          ev("late", "2026-05-20T09:30:00.000Z", "rsync -a /data nfs-01:/backup"),
        ]);
      }
      return page;
    });

    const res = await request(app)
      .post("/cases/c1/second-look")
      .send({ resynthesize: false })
      .then((r) => r)
      .finally(() => reads.mockRestore());
    expect(wrote).toBe(true);
    expect(res.status).toBe(200);
    expect(res.body.promoted).toBe(0);
    expect(res.body.leads).toHaveLength(1);
    expect(res.body.leads[0]).toContain("the raw timeline changed during the search");
    expect(res.body.summary).toContain("the raw timeline changed during the search");
    const meta = await synthMetaStore.load("c1");
    expect(meta.secondLook?.leads?.[0]).toContain("the raw timeline changed during the search");
    // Carried as a flag too, so the panel can say so even when no search became a lead.
    expect(res.body.changedDuringRead).toBe(true);
    expect(meta.secondLook?.changedDuringRead).toBe(true);
  });

  it("promotes without re-synthesizing when the analyst sends resynthesize: false", async () => {
    const { app, stateStore, synthMetaStore } = await harness();
    await seedSynthesis(app);
    // The stamp of the last real model call. A re-synthesis would move it; nothing else does.
    const before = (await synthMetaStore.load("c1")).lastSynthesizedAt;

    const res = await request(app).post("/cases/c1/second-look").send({ resynthesize: false });
    expect(res.status).toBe(200);
    expect(res.body.promoted).toBe(1);
    expect(res.body.resynthesized).toBe(false);

    const after = await stateStore.load("c1");
    expect(after.forensicTimeline.some((e) => e.id === "rawhit")).toBe(true);
    const meta = await synthMetaStore.load("c1");
    expect(meta.lastSynthesizedAt).toBe(before); // the conclusions were deliberately left alone
    expect(meta.secondLook?.promoted).toBe(1); // but the sweep itself is still on the record
    // The AI chip must say so: the timeline now holds rows the conclusions never saw.
    expect(meta.outOfDate?.reason).toBe("rows promoted by second look");
  });

  it("does not mark the conclusions out of date after a re-synthesis", async () => {
    const { app, synthMetaStore } = await harness();
    await seedSynthesis(app);
    await request(app).post("/cases/c1/second-look").send({});
    expect((await synthMetaStore.load("c1")).outOfDate).toBeUndefined();
  });

  it("treats a missing or non-boolean flag as the default, never as the opt-out", async () => {
    // The opt-out leaves the record changed and the conclusions stale. A typo must not produce it.
    const { app } = await harness();
    await seedSynthesis(app);
    const res = await request(app).post("/cases/c1/second-look").send({ resynthesize: "no" });
    expect(res.status).toBe(200);
    expect(res.body.resynthesized).toBe(true);
  });

  it("answers 501 with a reason when the super-timeline is not configured", async () => {
    const { app } = await harness({ withSuperTimeline: false });
    const res = await request(app).post("/cases/c1/second-look").send({});
    expect(res.status).toBe(501);
    expect(res.body.error).toMatch(/super-timeline/i);
  });

  // Bug #7: the sweep promoted rows, THEN the re-synthesis threw for want of a provider, and the
  // route answered 500 — "did not run" — over a forensic timeline it had already changed.
  it("answers 501 BEFORE the sweep when re-synthesis is asked for and no AI provider is set", async () => {
    const { app, stateStore } = await aiOffHarness();
    const res = await request(app).post("/cases/c1/second-look").send({});
    expect(res.status).toBe(501);
    expect(res.body.error).toMatch(/Re-synthesi[sz]e/);
    const after = await stateStore.load("c1");
    expect(
      after.forensicTimeline.some((e) => e.id === "rawhit"),
      "no row may be promoted",
    ).toBe(false);
  });

  it("still promotes offline when the analyst sends resynthesize: false", async () => {
    const { app, stateStore } = await aiOffHarness();
    const res = await request(app).post("/cases/c1/second-look").send({ resynthesize: false });
    expect(res.status).toBe(200);
    expect(res.body.promoted).toBe(1);
    expect(res.body.resynthesized).toBe(false);
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline.some((e) => e.id === "rawhit")).toBe(true);
  });
});

// #3351: the dashboard measures the preview by itself — on connect, reload, reveal, from a second
// dashboard — and since #3290 every measure reads the whole window. The answer is kept, keyed on the
// case revision plus a hash of the built requests, so a repeat with nothing changed reads nothing, and
// any change to an input the sweep reads reads again.
describe("the preview is kept until an input changes (#3351)", () => {
  beforeEach(() => resetLimiters()); // a dozen syntheses in one file trip the per-process AI limiter
  afterEach(() => vi.restoreAllMocks());

  const spyWindow = () => vi.spyOn(SuperTimelineStore.prototype, "windowPage");
  const preview = async (app: Awaited<ReturnType<typeof harness>>["app"]) => {
    const res = await request(app).get("/cases/c1/second-look/preview");
    expect(res.status).toBe(200);
    return res.body as Record<string, unknown>;
  };
  const offlinePipeline = (h: Awaited<ReturnType<typeof harness>>) =>
    buildRuntimePipeline({
      stateStore: h.stateStore,
      store: h.store,
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    });

  async function seeded() {
    const h = await harness();
    await seedSynthesis(h.app);
    const reads = spyWindow();
    const first = await preview(h.app);
    expect(reads.mock.calls.length, "the first preview reads the window").toBeGreaterThan(0);
    return { ...h, reads, first };
  }

  it("reads the window once for two previews with no write between them", async () => {
    const { app, reads, first } = await seeded();
    const n = reads.mock.calls.length;
    const second = await preview(app);
    expect(reads.mock.calls.length).toBe(n);
    expect(second).toEqual(first);
    expect(second.searchedRows).toBe(first.searchedRows);
    expect(second.windowRows).toBe(first.windowRows);
  });

  it("reads again after a forensic event is added, and the answer shows it", async () => {
    const { app, reads, first, stateStore } = await seeded();
    const n = reads.mock.calls.length;
    const st = await stateStore.load("c1");
    st.forensicTimeline.push(
      ev("rawhit", "2026-05-20T10:00:00.000Z", "rsync -a /data nfs-01:/backup archive.zip"),
    );
    await stateStore.save(st);
    const next = await preview(app);
    expect(reads.mock.calls.length).toBeGreaterThan(n);
    expect(first.wouldPromote).toBe(1);
    expect(next.wouldPromote, "the row is already in the forensic timeline").toBe(0);
  });

  it("reads again after a super-timeline append, and the answer shows it", async () => {
    const { app, reads, first, superTimelineStore } = await seeded();
    const n = reads.mock.calls.length;
    await superTimelineStore.append("c1", [
      ev("rawhit2", "2026-05-20T10:30:00.000Z", "rsync again to nfs-01"),
    ]);
    const next = await preview(app);
    expect(reads.mock.calls.length).toBeGreaterThan(n);
    expect(next.wouldPromote).toBe((first.wouldPromote as number) + 1);
  });

  it("reads again after a second look promoted rows", async () => {
    const { app, reads } = await seeded();
    const run = await request(app).post("/cases/c1/second-look").send({ resynthesize: false });
    expect(run.body.promoted).toBe(1);
    const n = reads.mock.calls.length;
    const next = await preview(app);
    expect(reads.mock.calls.length).toBeGreaterThan(n);
    expect(next.wouldPromote).toBe(0);
  });

  it("reads again after a scope change", async () => {
    const { app, reads, first, store } = await seeded();
    const n = reads.mock.calls.length;
    await new ScopeStore(store).save("c1", {
      start: "2026-05-20T10:30:00.000Z",
      end: "2026-05-20T12:00:00.000Z",
    });
    const next = await preview(app);
    expect(reads.mock.calls.length).toBeGreaterThan(n);
    expect(first.wouldPromote).toBe(1);
    expect(next.wouldPromote, "the raw hit is outside the new scope").toBe(0);
  });

  // Hypotheses and the model's evidence requests are NOT in the case revision. They reach the sweep
  // only through the built requests, which is why the key hashes those too.
  it("reads again after a hypothesis is added (not in the revision)", async () => {
    const { app, reads, first, store } = await seeded();
    const n = reads.mock.calls.length;
    await new HypothesisStore(store).add("c1", { title: "rsync staging to nfs-01", status: "open" });
    const next = await preview(app);
    expect(reads.mock.calls.length).toBeGreaterThan(n);
    expect(next.hypotheses).toBe((first.hypotheses as number) + 1);
  });

  it("reads again after the model's evidence requests change (not in the revision)", async () => {
    const { app, reads, first, store } = await seeded();
    const n = reads.mock.calls.length;
    const path = join(store.stateDir("c1"), "synth-meta.json");
    const meta = JSON.parse(await readFile(path, "utf8")) as {
      modelEvidenceRequests: { keywords: string[] }[];
    };
    meta.modelEvidenceRequests = [{ ...meta.modelEvidenceRequests[0], keywords: ["nothing-matches-this"] }];
    await writeFile(path, JSON.stringify(meta));
    const next = await preview(app);
    expect(reads.mock.calls.length).toBeGreaterThan(n);
    expect(first.wouldPromote).toBe(1);
    expect(next.wouldPromote).toBe(0);
    expect((next.leads as string[]).length).toBe(1);
  });

  it("keys on the built requests, so anything that changes them (asset overrides, fleet) misses", () => {
    const req = {
      source: "connective-ioc" as const,
      tag: "[second-look: ioc]",
      label: "ioc",
      keywords: ["host-a"],
      reason: "r",
    };
    const base = secondLookPreviewKey("rev", { requests: [req], window: {} });
    expect(secondLookPreviewKey("rev", { requests: [req], window: {} })).toBe(base);
    expect(
      secondLookPreviewKey("rev", { requests: [{ ...req, keywords: ["host-b"] }], window: {} }),
    ).not.toBe(base);
    expect(secondLookPreviewKey("rev", { requests: [{ ...req, host: "h" }], window: {} })).not.toBe(base);
    expect(secondLookPreviewKey("rev", { requests: [req], window: { from: "x" } })).not.toBe(base);
    expect(
      secondLookPreviewKey("rev", { requests: [req], window: {}, distinctBareHosts: new Set(["a"]) }),
    ).not.toBe(base);
    expect(secondLookPreviewKey("rev2", { requests: [req], window: {} })).not.toBe(base);
  });

  it("does not keep an answer when a write lands during the sweep", async () => {
    const h = await harness();
    await seedSynthesis(h.app);
    const original = SuperTimelineStore.prototype.windowPage;
    let wrote = false;
    const reads = vi.spyOn(SuperTimelineStore.prototype, "windowPage").mockImplementation(async function (
      this: SuperTimelineStore,
      caseId,
      q,
    ) {
      if (!wrote) {
        wrote = true;
        const st = await h.stateStore.load("c1");
        st.forensicTimeline.push(ev("late", "2026-05-20T10:10:00.000Z", "late write"));
        await h.stateStore.save(st);
      }
      return original.call(this, caseId, q);
    });
    await preview(h.app);
    const n = reads.mock.calls.length;
    await preview(h.app);
    expect(reads.mock.calls.length, "the raced answer was not kept").toBeGreaterThan(n);
    const m = reads.mock.calls.length;
    await preview(h.app);
    expect(reads.mock.calls.length, "the clean one was").toBe(m);
  });

  it("keeps nothing for an aborted preview", async () => {
    const h = await harness();
    await seedSynthesis(h.app);
    const pipeline = offlinePipeline(h);
    const reader = caseOpenState(h.store, h.stateStore);
    const ac = new AbortController();
    const original = SuperTimelineStore.prototype.windowPage;
    const reads = vi.spyOn(SuperTimelineStore.prototype, "windowPage").mockImplementation(async function (
      this: SuperTimelineStore,
      caseId,
      q,
    ) {
      const page = await original.call(this, caseId, q);
      ac.abort(); // the client left after the last page was read
      return page;
    });
    await pipeline.secondLookPreview("c1", ac.signal, reader).catch(() => undefined);
    expect(reads.mock.calls.length).toBeGreaterThan(0);
    reads.mockRestore();
    const again = spyWindow();
    await pipeline.secondLookPreview("c1", undefined, reader);
    expect(again.mock.calls.length, "the aborted sweep stored nothing").toBeGreaterThan(0);
    const n = again.mock.calls.length;
    await pipeline.secondLookPreview("c1", undefined, reader);
    expect(again.mock.calls.length, "a finished one is kept").toBe(n);
  });

  it("never serves the run from the cache", async () => {
    const { app, reads } = await seeded();
    const n = reads.mock.calls.length;
    const run = await request(app).post("/cases/c1/second-look").send({ resynthesize: false });
    expect(run.status).toBe(200);
    expect(reads.mock.calls.length, "the run read the window itself").toBeGreaterThan(n);
    expect(run.body.promoted).toBe(1);
  });

  it("caches nothing without a revision (a reader that cannot name one)", async () => {
    const h = await harness();
    await seedSynthesis(h.app);
    const pipeline = offlinePipeline(h);
    const reads = spyWindow();
    await pipeline.secondLookPreview("c1");
    const n = reads.mock.calls.length;
    expect(n).toBeGreaterThan(0);
    await pipeline.secondLookPreview("c1");
    expect(reads.mock.calls.length).toBe(2 * n);
  });

  it("gives a deleted and re-created case no hit", async () => {
    const { app, store, first } = await seeded();
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    const del = await request(app).post("/cases/c1/delete").send({ archiveFirst: "none" });
    expect(del.status).toBe(200);
    await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    await enableCaseAi(store, "c1");
    const stateStore = new StateStore(store);
    const fresh = emptyState("c1");
    fresh.forensicTimeline.push(ev("e1", "2026-05-20T09:00:00.000Z", "powershell -enc"));
    await stateStore.save(fresh);
    const res = await request(app).get("/cases/c1/second-look/preview");
    expect(res.status).toBe(200);
    expect(first.requests).toBe(1);
    expect(res.body.requests, "the new case has no synthesis, so nothing to search").toBe(0);
    expect(res.body.wouldPromote).toBe(0);
  });
});
