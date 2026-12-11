// #3551: a super-timeline text search stops reading worker pages once its client has gone.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { isAbortError } from "../../src/analysis/abortable.js";
import { createApp } from "../../src/server.js";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";

const ROWS = 2_500; // several 1,000-row scan pages, every row a candidate for "needle"

function ev(i: number): ForensicEvent {
  return {
    id: `r${i}`,
    timestamp: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
    description: `needle row ${i}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

const scanCalls = (spy: { mock: { calls: readonly (readonly unknown[])[] } }): number =>
  spy.mock.calls.filter(([msg]) => (msg as { op?: string }).op === "scanSuper").length;

describe("super-timeline search cancellation (#3551)", () => {
  let root: string;
  let cases: CaseStore;
  let store: SuperTimelineStore;
  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-super-abort-"));
    cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 100_000);
    await store.append(
      "c1",
      Array.from({ length: ROWS }, (_, i) => ev(i)),
    );
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await rm(root, { recursive: true, force: true });
  });

  it("answers exactly as before when no signal is given", async () => {
    const withSignal = await store.query("c1", {
      search: "needle",
      limit: 50,
      signal: new AbortController().signal,
    });
    const without = await store.query("c1", { search: "needle", limit: 50 });
    expect(withSignal).toEqual(without);
    expect(without.total).toBe(ROWS);
  });

  it("reads no scan page for a client that is already gone", async () => {
    const spy = vi.spyOn(caseSqliteWorker, "request");
    const ctl = new AbortController();
    ctl.abort();
    const err = await store.query("c1", { search: "needle", signal: ctl.signal }).catch((e: unknown) => e);
    expect(isAbortError(err)).toBe(true);
    expect(scanCalls(spy)).toBe(0);
  });

  it("stops before the next page once the client leaves mid-scan", async () => {
    const ctl = new AbortController();
    const real = caseSqliteWorker.request.bind(caseSqliteWorker);
    const spy = vi.spyOn(caseSqliteWorker, "request").mockImplementation(async (msg) => {
      const result = await real(msg);
      if ((msg as { op?: string }).op === "scanSuper") ctl.abort(); // gone while the first page was read
      return result;
    });
    const err = await store.query("c1", { search: "needle", signal: ctl.signal }).catch((e: unknown) => e);
    expect(isAbortError(err)).toBe(true);
    expect(scanCalls(spy)).toBe(1);
  });

  it("the route stops scanning when its client disconnects", async () => {
    const app = createApp(cases, { superTimelineStore: store });
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    const { port } = server.address() as AddressInfo;
    const real = caseSqliteWorker.request.bind(caseSqliteWorker);
    let hangUp = (): void => undefined;
    let settled = (): void => undefined;
    const done = new Promise<void>((r) => (settled = r));
    const spy = vi.spyOn(caseSqliteWorker, "request").mockImplementation(async (msg) => {
      const op = (msg as { op?: string }).op;
      if (op === "scanSuper") hangUp(); // the analyst moved on while the first page was read
      const result = await real(msg);
      if (op === "scanSuper") setTimeout(settled, 200);
      return result;
    });
    try {
      const req = httpRequest({ port, host: "127.0.0.1", path: "/cases/c1/super-timeline?q=needle" });
      req.on("error", () => undefined);
      hangUp = () => req.destroy();
      req.end();
      await done;
      expect(scanCalls(spy)).toBe(1);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
});
