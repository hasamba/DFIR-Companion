import { describe, it, expect, vi } from "vitest";
import express, { type Express, type Request, type Response, type NextFunction } from "express";
import request from "supertest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createDocxPreflight,
  docxPreflightDeps,
  docxPreflightRefusal,
  type DocxPreflightDeps,
} from "../../src/composition/docxPreflightGate.js";
import { HeavyReadGate, mountHeavyReadGate } from "../../src/composition/heavyReadGate.js";
import type { HeavyReadBudget } from "../../src/composition/heavyReadMemoryBudget.js";
import { DOCX_MAX_REPORT_LINES } from "../../src/reports/docx.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { ScopeStore } from "../../src/analysis/scope.js";
import { FalsePositiveStore, type FalsePositiveMarker } from "../../src/analysis/falsePositive.js";
import { loadFilteredState } from "../../src/reports/filteredState.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { createApp } from "../../src/server.js";

// #3644: a Word export too large to build is refused BEFORE the heavy-read gate reserves memory for
// it and before the report is loaded and rendered. The preflight knows only a lower bound on the
// report's lines (one timeline row per filtered forensic event), so it decides only when no scope
// window is set and the timeline section is on. Everything here is synthetic.

const LIMIT = DOCX_MAX_REPORT_LINES;

function deps(over: Partial<DocxPreflightDeps> = {}): DocxPreflightDeps {
  return {
    timelineEnabled: async () => true,
    hasScopeWindow: async () => false,
    countEvents: async () => LIMIT + 1,
    falsePositiveRowCount: async () => 0,
    ...over,
  };
}

/** Preflight → a recording stub gate → a route that records whether the export ran. */
function harness(d: DocxPreflightDeps) {
  const app: Express = express();
  const calls = { gate: 0, handler: 0 };
  app.use("/cases/:id/report.docx", createDocxPreflight(d));
  app.use("/cases/:id", (_req: Request, _res: Response, next: NextFunction) => {
    calls.gate++;
    next();
  });
  app.get("/cases/:id/report.docx", (_req: Request, res: Response) => {
    calls.handler++;
    res.status(200).send("docx");
  });
  return { app, calls };
}

describe("Word export preflight (#3644)", () => {
  it("refuses a too-large export with 413 before the gate and the export run", async () => {
    const { app, calls } = harness(deps());
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(413);
    expect(res.body.error).toMatch(/too large for a Word export/);
    expect(res.body.error).toMatch(/at least 50,001 lines/);
    expect(res.body.error).toMatch(/HTML or Markdown report/);
    expect(calls).toEqual({ gate: 0, handler: 0 });
  });

  it("refuses a HEAD request the same way", async () => {
    const { app, calls } = harness(deps());
    const res = await request(app).head("/cases/c1/report.docx");
    expect(res.status).toBe(413);
    expect(calls).toEqual({ gate: 0, handler: 0 });
  });

  it("lets an export at the limit through", async () => {
    const { app, calls } = harness(deps({ countEvents: async () => LIMIT }));
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(200);
    expect(calls).toEqual({ gate: 1, handler: 1 });
  });

  it("does not decide when a scope window is set: the full path decides", async () => {
    const { app, calls } = harness(deps({ hasScopeWindow: async () => true }));
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(200);
    expect(calls.handler).toBe(1);
  });

  it("subtracts the rows the false-positive markers remove from the bound", async () => {
    const d = deps({ countEvents: async () => LIMIT + 5, falsePositiveRowCount: async () => 10 });
    const { app, calls } = harness(d);
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(200);
    expect(calls.handler).toBe(1);
  });

  it("reads no false-positive rows when the case is under the limit anyway", async () => {
    const rows = vi.fn(async () => 0);
    const { app } = harness(deps({ countEvents: async () => LIMIT, falsePositiveRowCount: rows }));
    expect((await request(app).get("/cases/c1/report.docx")).status).toBe(200);
    expect(rows).not.toHaveBeenCalled();
  });

  it("does not decide when the template leaves the timeline out", async () => {
    const { app, calls } = harness(deps({ timelineEnabled: async () => false }));
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(200);
    expect(calls.handler).toBe(1);
  });

  it("never refuses an export because the preflight itself failed", async () => {
    const d = deps({
      countEvents: async () => {
        throw new Error("index unavailable");
      },
    });
    const { app, calls } = harness(d);
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(200);
    expect(calls.handler).toBe(1);
    await expect(docxPreflightRefusal("c1", d)).resolves.toBeNull();
  });

  it("leaves other methods and paths alone", async () => {
    const count = vi.fn(async () => LIMIT + 1);
    const app: Express = express();
    app.use("/cases/:id/report.docx", createDocxPreflight(deps({ countEvents: count })));
    app.post("/cases/:id/report.docx", (_req, res) => res.status(204).end());
    app.get("/cases/:id/report.docx/x", (_req, res) => res.status(204).end());
    expect((await request(app).post("/cases/c1/report.docx")).status).toBe(204);
    expect((await request(app).get("/cases/c1/report.docx/x")).status).toBe(204);
    expect(count).not.toHaveBeenCalled();
  });

  it("answers 413, not the gate's 503, when the gate could never fit the export", async () => {
    const noRoom: HeavyReadBudget = {
      estimate: async () => 1_000,
      fits: () => false,
      floor: (need) => need,
      revision: async () => null,
      warmCost: () => undefined,
      describe: () => "no room",
    };
    const build = (withPreflight: boolean) => {
      const app: Express = express();
      if (withPreflight) app.use("/cases/:id/report.docx", createDocxPreflight(deps()));
      const limits = {
        concurrency: 1,
        queueLimit: 4,
        retryAfterSeconds: 1,
        idleHoldMs: 10,
        memoryGiveUpMs: 20,
      };
      mountHeavyReadGate(app, new HeavyReadGate(limits, noRoom));
      app.get("/cases/:id/report.docx", (_req, res) => res.status(200).send("docx"));
      return app;
    };
    // Control: without the preflight the gate gives up and the analyst gets the generic busy answer.
    expect((await request(build(false)).get("/cases/c1/report.docx")).status).toBe(503);
    const res = await request(build(true)).get("/cases/c1/report.docx");
    expect(res.status).toBe(413);
    expect(res.body.error).toMatch(/too large for a Word export/);
  }, 20_000);
});

function event(i: number, id = `evt-${i}`): ForensicEvent {
  return {
    id,
    timestamp: `2026-01-01T00:00:${String(i).padStart(2, "0")}Z`,
    description: `synthetic event ${i}`,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

function fpMarker(ref: string): FalsePositiveMarker {
  return {
    id: `event:${ref}`,
    kind: "event",
    ref,
    reason: "other",
    note: "synthetic",
    markedAt: "2026-01-01T00:00:00Z",
    markedBy: "analyst",
  };
}

describe("Word export preflight wiring (#3644)", () => {
  async function fixture(events: number, extra: ForensicEvent[] = []) {
    const root = await mkdtemp(join(tmpdir(), "dfir-docx-preflight-"));
    const store = new CaseStore(root);
    const stateStore = new StateStore(store);
    await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    const state = emptyState("c1");
    state.forensicTimeline = [...Array.from({ length: events }, (_, i) => event(i)), ...extra];
    await stateStore.save(state);
    return { store, stateStore };
  }

  async function boundAndRendered(store: CaseStore, stateStore: StateStore, markers: FalsePositiveMarker[]) {
    const falsePositives = new FalsePositiveStore(store);
    await falsePositives.save("c1", markers);
    const d = docxPreflightDeps({ store, stateStore });
    const total = await d.countEvents("c1");
    const bound = total - (await d.falsePositiveRowCount("c1"));
    const filtered = await loadFilteredState(
      { state: stateStore, cases: store, scope: new ScopeStore(store), falsePositives },
      "c1",
    );
    return { total, bound, rendered: filtered.forensicTimeline.length };
  }

  it("the bound never exceeds the rows the report renders (no scope, FP-marked events)", async () => {
    const { store, stateStore } = await fixture(12);
    // Two real event ids and one id that matches no event: only the two matched rows come off.
    const markers = [fpMarker("evt-1"), fpMarker("EVT-2"), fpMarker("evt-none")];
    const { total, bound, rendered } = await boundAndRendered(store, stateStore, markers);
    expect(total).toBe(12);
    expect(rendered).toBe(10);
    expect(bound).toBe(rendered);
  }, 60_000);

  it("one marker over many stored rows sharing its id: the bound still never exceeds the render", async () => {
    // Duplicate ids survive storage, and the report drops every row whose trimmed, lower-cased id
    // matches a marker, so one marker can remove several rows (review of #3644).
    const extra = [event(20, "evt-1"), event(21, "evt-1"), event(22, " EVT-1 "), event(23, "Evt-2")];
    const { store, stateStore } = await fixture(12, extra);
    const markers = [fpMarker("evt-1"), fpMarker("EVT-2"), fpMarker("evt-none")];
    const { total, bound, rendered } = await boundAndRendered(store, stateStore, markers);
    expect(total).toBe(16);
    expect(rendered).toBe(10);
    expect(bound).toBeLessThanOrEqual(rendered);
    expect(bound).toBe(rendered);
  }, 60_000);

  it("createApp answers 413 before the report is built when the case is too large", async () => {
    const { store, stateStore } = await fixture(1);
    const writer = new ReportWriter(store, stateStore);
    const docx = vi.spyOn(writer, "docx");
    const query = stateStore.queryForensicTimeline.bind(stateStore);
    vi.spyOn(stateStore, "queryForensicTimeline").mockImplementation(async (caseId, q) => ({
      ...(await query(caseId, q)),
      total: LIMIT + 1,
    }));
    const app = createApp(store, { stateStore, reportWriter: writer });
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(413);
    expect(res.body.error).toMatch(/at least 50,001 lines/);
    expect(docx).not.toHaveBeenCalled();
  }, 60_000);
});
