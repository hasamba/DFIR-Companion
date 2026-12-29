// The server sends its job list when the live socket connects. The dashboard took it for a change and
// read the cockpit a second time on every case open. The list now carries the time it was made, and
// the cockpit is read again only when the one on screen was read before that.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const EARLY = "2026-01-01T00:00:01.000Z";
const LIST = "2026-01-01T00:00:02.000Z";
const LATE = "2026-01-01T00:00:03.000Z";

interface CockpitApi {
  loadCockpit: (caseId?: string) => Promise<void>;
  cockpitReadSince: (caseId: string, since: string, read: () => void) => void;
}

function cockpit() {
  let paints = 0;
  const body = {
    set innerHTML(_html: string) {
      paints += 1;
    },
  };
  const answers: Array<(v: unknown) => void> = [];
  const rejects: Array<(e: unknown) => void> = [];
  const caseBox = { value: "c1" };
  const listeners: Record<string, () => void> = {};
  const api = loadDashboardModule<CockpitApi>(
    "dashboard-cockpit.js",
    ["dashboard-escape.js", "dashboard-time.js", "dashboard-fragments.js", "dashboard-cockpit-story.js"],
    {
      lastCockpit: null,
      lastCockpitRenderSignature: "",
      document: {
        getElementById: (id: string) => (id === "cockpitBody" ? body : id === "caseId" ? caseBox : null),
      },
      addEventListener: (name: string, fn: () => void) => (listeners[name] = fn),
      investigatorName: () => "",
      fetch: () =>
        new Promise((resolve, reject) => {
          answers.push(resolve);
          rejects.push(reject);
        }),
    },
  );
  const answer = (i: number, readStartedAt?: string) =>
    answers[i]({
      ok: true,
      json: async () => ({
        caseId: "c1",
        phase: "triage",
        sections: {},
        parked: [],
        story: null,
        readStartedAt,
      }),
    });
  return {
    api,
    answer,
    rejects,
    caseBox,
    paints: () => paints,
    abandon: () => listeners["dfir:panel-requests-abandoned"](),
  };
}

describe("cockpitReadSince", () => {
  it("waits for a read on its way and does nothing when that read started after the list", async () => {
    const c = cockpit();
    const read = vi.fn();
    const first = c.api.loadCockpit("c1");
    c.api.cockpitReadSince("c1", LIST, read);
    expect(read).not.toHaveBeenCalled();
    c.answer(0, LATE);
    await first;
    expect(read).not.toHaveBeenCalled();
  });

  it("reads again when the read on its way started before the list", async () => {
    const c = cockpit();
    const read = vi.fn();
    const first = c.api.loadCockpit("c1");
    c.api.cockpitReadSince("c1", LIST, read);
    c.answer(0, EARLY);
    await first;
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("reads again when that read failed, or an older server sent no time", async () => {
    const failed = cockpit();
    const read = vi.fn();
    const first = failed.api.loadCockpit("c1");
    failed.api.cockpitReadSince("c1", LIST, read);
    failed.rejects[0](new Error("boom"));
    await first;
    expect(read).toHaveBeenCalledTimes(1);

    const old = cockpit();
    const second = old.api.loadCockpit("c1");
    old.answer(0);
    await second;
    old.api.cockpitReadSince("c1", LIST, read);
    expect(read).toHaveBeenCalledTimes(2);
  });

  it("reads at once when nothing is on its way and nothing was read", () => {
    const c = cockpit();
    const read = vi.fn();
    c.api.cockpitReadSince("c1", LIST, read);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("drops the check when the reads are abandoned, and is not held up by them later", async () => {
    const c = cockpit();
    const read = vi.fn();
    void c.api.loadCockpit("c1"); // never settles
    c.api.cockpitReadSince("c1", LIST, read);
    c.abandon();
    expect(read).not.toHaveBeenCalled();
    c.api.cockpitReadSince("c1", LIST, read);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("does not repaint the cockpit when only the read time moved", async () => {
    const c = cockpit();
    const first = c.api.loadCockpit("c1");
    c.answer(0, EARLY);
    await first;
    const before = c.paints();
    const second = c.api.loadCockpit("c1");
    c.answer(1, LATE);
    await second;
    expect(c.paints()).toBe(before);
  });

  it("reads nothing for a case the analyst has left", async () => {
    const c = cockpit();
    const read = vi.fn();
    const first = c.api.loadCockpit("c1");
    c.api.cockpitReadSince("c1", LIST, read);
    c.caseBox.value = "c2";
    c.answer(0, EARLY);
    await first;
    expect(read).not.toHaveBeenCalled();
  });
});

describe("the refresh after a job push", () => {
  beforeEach(() => void vi.useFakeTimers());
  afterEach(() => void vi.useRealTimers());

  function jobs() {
    const loadCockpit = vi.fn(() => Promise.resolve());
    const cockpitReadSince = vi.fn();
    const api = loadDashboardModule<{
      scheduleJobUiRefresh: (caseId: string, jobs?: unknown, snapshotAt?: string) => void;
    }>("dashboard-jobs.js", ["dashboard-escape.js", "dashboard-values.js", "dashboard-fragments.js"], {
      document: {
        getElementById: (id: string) => (id === "caseId" ? { value: "c1" } : null),
        addEventListener: () => {},
      },
      fetch: () => Promise.resolve({ ok: true, status: 200, json: async () => ({ jobs: [] }) }),
      deepPassBusy: () => false,
      deepPassJob: () => null,
      applyDeepPassGate: () => {},
      loadCockpit,
      cockpitReadSince,
      setTimeout: (fn: () => void, ms: number) => globalThis.setTimeout(fn, ms),
      clearTimeout: (id: unknown) => globalThis.clearTimeout(id as number),
    });
    return { api, loadCockpit, cockpitReadSince };
  }

  it("only checks the cockpit for the list sent on connect", async () => {
    const j = jobs();
    j.api.scheduleJobUiRefresh("c1", [], LIST);
    await vi.advanceTimersByTimeAsync(2000);
    expect(j.cockpitReadSince).toHaveBeenCalledWith("c1", LIST, expect.any(Function));
    expect(j.loadCockpit).not.toHaveBeenCalled();
  });

  it("reads the cockpit for a real change, also when it comes just before or after the list", async () => {
    for (const order of [["change"], ["change", "list"], ["list", "change"]]) {
      const j = jobs();
      for (const push of order) j.api.scheduleJobUiRefresh("c1", [], push === "list" ? LIST : undefined);
      await vi.advanceTimersByTimeAsync(2000);
      expect(j.loadCockpit, order.join(" then ")).toHaveBeenCalledTimes(1);
      expect(j.cockpitReadSince).not.toHaveBeenCalled();
    }
  });
});
