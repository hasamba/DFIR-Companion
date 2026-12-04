import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3295 — an assign made from the Now cockpit used its own save path, so it could reach the server
// ahead of a bulk assign still working through its list, and the older bulk choice then won on
// disk. The cockpit assign now waits in the finding-workflow write queue (#3219), in the order the
// analyst acted, and a failure is still reported to the analyst.

interface BulkResult {
  done: number;
  failed: { id: string; why: string }[];
  skipped: number;
}
interface Api {
  loadFindingWorkflow(caseId: string): void;
  bulkSetFindingWorkflow(ids: readonly string[], patch: Record<string, string>): Promise<BulkResult>;
  cockpitAction(el: unknown): Promise<void>;
}

interface Pending {
  url: string;
  body: Record<string, unknown>;
  resolve(body: unknown, init?: { ok?: boolean; status?: number }): void;
}

function harness(promptAnswer: string | null = "bob@example.test") {
  const pending: Pending[] = [];
  const alerts: string[] = [];
  const caseEl = { value: "A" };
  const cockpitBody = { innerHTML: "" };
  const globals = {
    lastCockpit: null,
    lastCockpitRenderSignature: "",
    document: {
      getElementById: (id: string) => (id === "caseId" ? caseEl : id === "cockpitBody" ? cockpitBody : null),
      querySelector: () => null,
    },
    fetch: (url: string, init?: { body?: string }) =>
      new Promise((res) => {
        pending.push({
          url,
          body: init && init.body ? JSON.parse(init.body) : {},
          resolve: (b, i = {}) =>
            res({ ok: i.ok ?? true, status: i.status ?? 200, json: () => Promise.resolve(b) }),
        });
      }),
    prompt: () => promptAnswer,
    confirm: () => true,
    alert: (text: string) => alerts.push(text),
    investigatorName: () => "alice",
    DfirState: { lastState: () => ({ findings: [] }) },
    render: () => {},
    showToast: () => {},
    loadPins: () => {},
    loadHypotheses: () => {},
    escAttr: (s: string) => String(s),
    esc: (s: string) => String(s),
    _workflowInitials: (s: string) => s.slice(0, 2),
    ICON_FLOW: "<svg/>",
    ICON_USER: "<svg/>",
  };
  const api = loadDashboardModule<Api>(
    "dashboard-cockpit.js",
    [
      "dashboard-escape.js",
      "dashboard-time.js",
      "dashboard-fragments.js",
      "dashboard-cockpit-story.js",
      "dashboard-finding-workflow.js",
    ],
    globals,
  );
  return { api, pending, alerts };
}

const tick = () => new Promise((r) => setTimeout(r, 0));
const flush = async () => {
  for (let i = 0; i < 5; i++) await tick();
};
const card = () => ({ dataset: { id: "card-1", cockpitAction: "assign" }, disabled: false });
const isCockpitCard = (p: Pending) => p.url.includes("/cockpit/cards/");

async function opened(h: ReturnType<typeof harness>) {
  h.api.loadFindingWorkflow("A");
  h.pending.shift()!.resolve([]);
  await tick();
}

describe("cockpit assign goes through the finding-workflow write queue (#3295)", () => {
  it("waits for a running bulk assign, so the analyst's later choice reaches the server last", async () => {
    const h = harness();
    await opened(h);
    const run = h.api.bulkSetFindingWorkflow(["f1", "f2"], { assignee: "carol@example.test" });
    const action = h.api.cockpitAction(card());
    const order: string[] = [];
    for (let i = 0; i < 3; i++) {
      await flush();
      expect(h.pending).toHaveLength(1);
      const p = h.pending.shift()!;
      const fid = p.url.split("/")[4];
      order.push(isCockpitCard(p) ? `cockpit=${String(p.body.value)}` : `${fid}=${String(p.body.assignee)}`);
      p.resolve(isCockpitCard(p) ? { ok: true } : { record: { findingId: fid, assignee: p.body.assignee } });
    }
    await run;
    await flush();
    expect(order).toEqual(["f1=carol@example.test", "f2=carol@example.test", "cockpit=bob@example.test"]);
    // After a saved assign the cockpit reloads itself and the finding workflow.
    expect(h.pending.some((p) => p.url.includes("/cockpit"))).toBe(true);
    h.pending.splice(0).forEach((p) => p.resolve({}));
    await action;
    expect(h.alerts).toEqual([]);
  });

  it("a refused cockpit assign is still reported to the analyst", async () => {
    const h = harness();
    await opened(h);
    const el = card();
    const action = h.api.cockpitAction(el);
    await flush();
    const p = h.pending.shift()!;
    expect(isCockpitCard(p)).toBe(true);
    p.resolve({ error: "card not found" }, { ok: false, status: 404 });
    await action;
    expect(h.alerts).toHaveLength(1);
    expect(h.alerts[0]).toContain("card not found");
    expect(el.disabled).toBe(false);
  });

  it("a cancelled prompt sends nothing", async () => {
    const h = harness(null);
    await opened(h);
    await h.api.cockpitAction(card());
    await flush();
    expect(h.pending).toHaveLength(0);
  });
});
