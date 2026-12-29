// The jobs popover must show every job its badge counts.
//
// Reported as "the chip says ⚙ 3 jobs, and none of them are in the list". The popover renders a
// bounded number of rows, newest first, and it took them straight off the top of the cache — so a
// burst of finished rows (a multi-file import mints one per file) filled the whole budget and
// pushed the still-queued work off the end. The badge counted the whole cache and the list showed
// twelve rows of history, and the two flatly contradicted each other.
//
// This drives the real module in a vm context, the way the browser loads it (see
// helpers/dashboardModule.ts). renderJobs is private, so the test reaches it through loadJobs() —
// the same path the WS refresh takes.
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface JobsApi {
  loadJobs: () => Promise<void>;
}

type StubJob = {
  id: string;
  kind: string;
  status: string;
  model?: string;
  cancellable?: boolean;
  resumable?: boolean;
  failure?: { retryable: boolean };
  queuedAt?: string;
  startedAt?: string;
  endedAt?: string;
  detail?: string;
};

/** Minimal stand-ins for the page: one input, one badge, one menu, and inert everything else. */
function pageStubs(jobs: StubJob[]) {
  const menu = {
    innerHTML: "",
    style: { display: "none" },
    querySelectorAll: () => [] as unknown[],
  };
  const badge = { textContent: "", style: { display: "" }, addEventListener: () => {} };
  const elements: Record<string, unknown> = {
    caseId: { value: "INC-1" },
    jobsBadge: badge,
    jobsMenu: menu,
    status: { textContent: "" },
  };
  return {
    menu,
    badge,
    globals: {
      document: {
        getElementById: (id: string) => elements[id] ?? null,
        addEventListener: () => {},
      },
      fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve({ jobs }) }),
      // The deep-pass lock renderJobs ends on. Not the subject here; kept inert so it cannot
      // decide the outcome.
      deepPassBusy: () => false,
      deepPassJob: () => null,
      applyDeepPassGate: () => {},
      loadCockpit: () => Promise.resolve(),
    },
  };
}

const PRELOAD = [
  "dashboard-escape.js",
  "dashboard-text.js",
  "dashboard-time.js",
  "dashboard-values.js",
  "dashboard-fragments.js",
];

async function renderedRows(jobs: StubJob[]): Promise<{ ids: string[]; badge: string; html: string }> {
  const stubs = pageStubs(jobs);
  const api = loadDashboardModule<JobsApi>("dashboard-jobs.js", PRELOAD, stubs.globals);
  await api.loadJobs();
  const ids = [...stubs.menu.innerHTML.matchAll(/data-job-id="([^"]+)"/g)].map((m) => m[1]);
  return { ids, badge: stubs.badge.textContent, html: stubs.menu.innerHTML };
}

const finished = (n: number): StubJob[] =>
  Array.from({ length: n }, (_unused, i) => ({
    id: `done-${i}`,
    kind: "synthesis",
    status: "succeeded",
  }));

describe("the background-jobs popover", () => {
  it("shows every running or queued job the badge counts, however much history precedes it", async () => {
    // Newest first, as GET /api/jobs returns them: twenty finished rows ahead of the queued work.
    const { ids, badge } = await renderedRows([
      ...finished(20),
      { id: "queued-1", kind: "import", status: "queued", cancellable: true },
      { id: "queued-2", kind: "import", status: "queued", cancellable: true },
      { id: "running-1", kind: "import", status: "running", cancellable: true },
    ]);

    expect(badge).toBe("⚙ 3 jobs");
    expect(ids).toEqual(expect.arrayContaining(["queued-1", "queued-2", "running-1"]));
  });

  it("still fills the rest of the popover with recent history, newest first", async () => {
    const { ids } = await renderedRows([
      ...finished(20),
      { id: "queued-1", kind: "import", status: "queued", cancellable: true },
    ]);

    // The active row plus enough history to fill the budget — and in cache order, not reshuffled
    // with the active rows hoisted to the top: the popover reads as a timeline.
    expect(ids.length).toBeGreaterThan(1);
    expect(ids[0]).toBe("done-0");
    expect(ids).toContain("queued-1");
    expect(ids.indexOf("queued-1")).toBe(ids.length - 1);
  });

  // Three synthesis rows saying only "synthesis / failed" cannot tell "this model times out" from
  // "one run was unlucky". The row names the model that ran it.
  it("names the model running an AI job", async () => {
    const { html } = await renderedRows([
      { id: "synth-1", kind: "synthesis", status: "running", model: "anthropic/claude-sonnet-4" },
    ]);

    expect(html).toContain("anthropic/claude-sonnet-4");
  });

  // The popover only rebuilds its rows when the id/cancel/resume shape changes; every other refresh
  // patches the existing nodes. A model span that only EXISTS when the first render had a model is
  // a node updateJobRow cannot find later, so it is always emitted and hidden when empty.
  it("emits a hidden model slot for a job no model runs", async () => {
    const { html } = await renderedRows([{ id: "enrich-1", kind: "enrichment", status: "running" }]);

    expect(html).toContain("job-model");
    expect(html).toMatch(/class="job-model"[^>]*display:none/);
  });

  it("keeps a resumable interrupted job visible behind a wall of history", async () => {
    const { ids, badge } = await renderedRows([
      ...finished(20),
      { id: "stalled", kind: "import", status: "interrupted", resumable: true },
    ]);

    expect(badge).toBe("⚠ 1 job need attention");
    expect(ids).toContain("stalled");
  });

  it("stays visible at zero, and names the last synthesis in the popover and tooltip", async () => {
    const stubs = pageStubs([
      {
        id: "synth-9",
        kind: "synthesis",
        status: "succeeded",
        queuedAt: "2026-09-27T10:00:00.000Z",
        startedAt: "2026-09-27T10:00:05.000Z",
        endedAt: "2026-09-27T10:01:34.000Z",
      },
    ]);
    const api = loadDashboardModule<JobsApi>("dashboard-jobs.js", PRELOAD, stubs.globals);
    await api.loadJobs();

    expect(stubs.badge.style.display).toBe("");
    expect(stubs.badge.textContent).toBe("⚙ 0 jobs");
    expect((stubs.badge as { title?: string }).title).toContain("Last synthesis:");
    expect(stubs.menu.innerHTML).toContain('class="jobs-last-synth"');
    expect(stubs.menu.innerHTML).toMatch(/class="job-when">started .* · ended .* \(1m 29s\)</);
  });

  it("puts the time below the detail line in every row", async () => {
    const { html } = await renderedRows([
      {
        id: "imp-1",
        kind: "import",
        status: "running",
        detail: "evtx import — 3/10",
        startedAt: "2026-09-27T10:00:05.000Z",
      },
    ]);
    expect(html.indexOf('class="job-when"')).toBeGreaterThan(html.indexOf('class="job-detail"'));
  });
});
