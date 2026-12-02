import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3229 — a refused or failed finding status / assignee PATCH looked saved: the native <select>
// kept the unsaved value and nothing was said. A failure now re-renders from the last SAVED map
// (reverting the control) and raises an error toast; a stale answer (case switch, newer edit of
// the same finding) does neither.

interface Api {
  loadFindingWorkflow(caseId: string): void;
  findingWorkflowControls(fid: string): string;
  setFindingWorkflowStatus(fid: string, value: string): void;
  assignFinding(fid: string): void;
}

interface Pending {
  url: string;
  resolve(body: unknown, init?: { ok?: boolean; status?: number; badJson?: boolean }): void;
  reject(err: Error): void;
}

function harness() {
  const pending: Pending[] = [];
  const renders: number[] = [];
  const toasts: { text: string; kind?: string }[] = [];
  let caseInput = "";
  let promptAnswer: string | null = null;
  const globals = {
    document: { getElementById: () => ({ value: caseInput }) },
    fetch: (url: string) =>
      new Promise((res, rej) => {
        pending.push({
          url,
          resolve: (body, init = {}) =>
            res({
              ok: init.ok ?? true,
              status: init.status ?? 200,
              json: () =>
                init.badJson ? Promise.reject(new SyntaxError("bad json")) : Promise.resolve(body),
            }),
          reject: rej,
        });
      }),
    DfirState: { lastState: () => ({ findings: [] }) },
    render: () => renders.push(1),
    investigatorName: () => "alice",
    showToast: (text: string, kind?: string) => toasts.push({ text, kind }),
    escAttr: (s: string) => String(s),
    esc: (s: string) => String(s),
    _workflowInitials: (s: string) => s.slice(0, 2),
    ICON_FLOW: "<svg/>",
    ICON_USER: "<svg/>",
  };
  const api = loadDashboardModule<Api>("dashboard-finding-workflow.js", [], globals);
  (api as unknown as { prompt: () => string | null }).prompt = () => promptAnswer;
  return {
    api,
    pending,
    renders,
    toasts,
    setCase: (id: string) => {
      caseInput = id;
    },
    setPrompt: (v: string | null) => {
      promptAnswer = v;
    },
  };
}

const rec = (fid: string, status: string, assignee = "") => ({ findingId: fid, status, assignee });
const statusOf = (html: string) => html.match(/<option value="([^"]*)" selected>/)?.[1] ?? "";
const tick = () => new Promise((r) => setTimeout(r, 0));

async function opened(h: ReturnType<typeof harness>, records: unknown[] = []) {
  h.setCase("A");
  h.api.loadFindingWorkflow("A");
  h.pending.shift()!.resolve(records);
  await tick();
}

describe("finding workflow save failures (#3229)", () => {
  it("a 400 reverts the status control and raises an error toast with the server's reason", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new")]);
    h.api.setFindingWorkflowStatus("f1", "resolved");
    const before = h.renders.length;
    h.pending.shift()!.resolve({ error: "store broke" }, { ok: false, status: 400 });
    await tick();
    expect(h.renders.length).toBe(before + 1);
    expect(statusOf(h.api.findingWorkflowControls("f1"))).toBe("new");
    expect(h.toasts).toHaveLength(1);
    expect(h.toasts[0].kind).toBe("error");
    expect(h.toasts[0].text).toContain("status");
    expect(h.toasts[0].text).toContain("store broke");
  });

  it("a non-JSON error body still reports the HTTP status", async () => {
    const h = harness();
    await opened(h);
    h.api.setFindingWorkflowStatus("f1", "resolved");
    h.pending.shift()!.resolve(null, { ok: false, status: 502, badJson: true });
    await tick();
    expect(h.toasts[0].text).toContain("502");
  });

  it("a network failure says 'network error' and names the assignee field", async () => {
    const h = harness();
    await opened(h);
    h.setPrompt("bob");
    h.api.assignFinding("f1");
    h.pending.shift()!.reject(new TypeError(""));
    await tick();
    expect(h.toasts).toHaveLength(1);
    expect(h.toasts[0].text).toContain("assignee");
    expect(h.toasts[0].text).toContain("network error");
  });

  it("a successful save updates the map with no toast", async () => {
    const h = harness();
    await opened(h);
    h.api.setFindingWorkflowStatus("f1", "in_review");
    h.pending.shift()!.resolve({ record: rec("f1", "in_review") });
    await tick();
    expect(statusOf(h.api.findingWorkflowControls("f1"))).toBe("in_review");
    expect(h.toasts).toEqual([]);
  });

  it("an older PATCH failing after a newer one succeeded neither reverts nor toasts", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new")]);
    h.api.setFindingWorkflowStatus("f1", "in_progress");
    h.api.setFindingWorkflowStatus("f1", "resolved");
    const [first, second] = [h.pending.shift()!, h.pending.shift()!];
    second.resolve({ record: rec("f1", "resolved") });
    await tick();
    const before = h.renders.length;
    first.resolve({ error: "late" }, { ok: false, status: 400 });
    await tick();
    expect(statusOf(h.api.findingWorkflowControls("f1"))).toBe("resolved");
    expect(h.renders.length).toBe(before);
    expect(h.toasts).toEqual([]);
  });

  it("an older PATCH succeeding after a newer one does not overwrite the newer value", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new")]);
    h.api.setFindingWorkflowStatus("f1", "in_progress");
    h.api.setFindingWorkflowStatus("f1", "resolved");
    const [first, second] = [h.pending.shift()!, h.pending.shift()!];
    second.resolve({ record: rec("f1", "resolved") });
    await tick();
    first.resolve({ record: rec("f1", "in_progress") });
    await tick();
    expect(statusOf(h.api.findingWorkflowControls("f1"))).toBe("resolved");
  });

  it("a failure arriving after a case switch neither renders nor toasts", async () => {
    const h = harness();
    await opened(h);
    h.api.setFindingWorkflowStatus("f1", "resolved");
    const patchA = h.pending.shift()!;
    h.setCase("B");
    h.api.loadFindingWorkflow("B");
    h.pending.shift()!.resolve([]);
    await tick();
    const before = h.renders.length;
    patchA.resolve({ error: "store broke" }, { ok: false, status: 400 });
    await tick();
    expect(h.renders.length).toBe(before);
    expect(h.toasts).toEqual([]);
  });
});
