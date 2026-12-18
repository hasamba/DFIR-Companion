import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { FakeDocument, type FakeEl, flush, routedFetch } from "./serverSetsFakeDom.js";

// #3820: on a 409 the New Case dialog shows the server's own message. Since #3779 the server says
// either a neutral "not available" or a specific reason; the dialog must never claim the case
// "already exists" or offer to connect to it on its own.

interface NewCaseApi {
  openNewCase(): Promise<void>;
  createNewCase(): Promise<void>;
  initNewCase(): void;
}

function harness(conflict: { status: number; body?: Record<string, unknown> }) {
  const doc = new FakeDocument();
  doc.add("input", "ncCaseId", "ncName", "ncInvestigator", "caseId", "ncPassword", "ncPasswordConfirm");
  doc.add("div", "ncMsg", "ncTemplateDesc", "newCaseOverlay");
  doc.add("label", "ncHuntClientRow");
  doc.add("select", "ncServerSet", "ncTemplate", "ncHuntClient");
  doc.add("button", "newCaseBtn", "seedDemoBtn", "ncCreate", "ncCancel");
  const net = routedFetch({
    "GET /server-sets": { body: { defaultId: "", sets: [] } },
    "GET /client-profiles": { body: [] },
    "GET /api/next-case-id": { body: { caseId: "INC-2026-001" } },
    "POST /cases": conflict,
  });
  const api = loadDashboardModule<NewCaseApi>("dashboard-new-case.js", ["dashboard-server-sets.js"], {
    document: doc,
    fetch: net.fetch,
    localStorage: { getItem: () => "", setItem: () => {} },
    populateTemplateSelect: () => {},
    selectedNewCasePlaybook: () => ({ kind: "none" }),
    onTemplateSelectChange: () => {},
    loadCaseList: () => {},
    connect: () => {},
    alert: () => {},
  });
  api.initNewCase();
  const el = (id: string) => doc.getElementById(id) as FakeEl;
  const create = async () => {
    await api.openNewCase();
    await flush();
    el("ncName").value = "Case name";
    await api.createNewCase();
  };
  return { el, create };
}

describe("New Case: a 409 shows the server's message (#3820)", () => {
  it("shows the server's error text as-is", async () => {
    const serverText = "case id INC-2026-001 is not available — pick a different id";
    const h = harness({ status: 409, body: { error: serverText } });
    await h.create();
    expect(h.el("ncMsg").textContent).toBe(serverText);
  });

  it("falls back to a neutral message when the body has no error", async () => {
    const h = harness({ status: 409, body: {} });
    await h.create();
    const text = h.el("ncMsg").textContent;
    expect(text).toMatch(/not available/);
    expect(text).toMatch(/different id/);
    expect(text).not.toMatch(/already exists/);
    expect(text).not.toMatch(/Connect/i);
  });
});
