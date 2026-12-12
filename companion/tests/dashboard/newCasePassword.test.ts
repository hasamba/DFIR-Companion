import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { FakeDocument, type FakeEl, flush, routedFetch } from "./serverSetsFakeDom.js";

// New Case → optional case password. Typed twice; nothing is sent until both match and meet the
// minimum, and a blank password creates the case with none.

interface NewCaseApi {
  openNewCase(): Promise<void>;
  createNewCase(): Promise<void>;
  initNewCase(): void;
}

const HUNT = { kind: "type", id: "threat-hunt", def: { id: "threat-hunt", mode: "hunt" } };

function harness(pick: Record<string, unknown> = { kind: "none" }) {
  const doc = new FakeDocument();
  doc.add("input", "ncCaseId", "ncName", "ncInvestigator", "caseId", "ncPassword", "ncPasswordConfirm");
  doc.add("div", "ncMsg", "ncTemplateDesc", "newCaseOverlay");
  doc.add("label", "ncHuntClientRow");
  doc.add("select", "ncServerSet", "ncTemplate", "ncHuntClient");
  doc.add("button", "newCaseBtn", "seedDemoBtn", "ncCreate", "ncCancel");
  const net = routedFetch({
    "GET /server-sets": { body: { defaultId: "", sets: [] } },
    "GET /client-profiles": { body: [{ id: "client-a-1", name: "Client A" }] },
    "GET /api/next-case-id": { body: { caseId: "INC-2026-001" } },
    "POST /cases": { status: 201, body: {} },
    "POST /cases/INC-2026-001/unlock": { body: { ok: true } },
    "POST /cases/INC-2026-001/hunt/client": { body: {} },
  });
  const api = loadDashboardModule<NewCaseApi>("dashboard-new-case.js", ["dashboard-server-sets.js"], {
    document: doc,
    fetch: net.fetch,
    localStorage: { getItem: () => "", setItem: () => {} },
    populateTemplateSelect: () => {},
    selectedNewCasePlaybook: () => pick,
    onTemplateSelectChange: () => {},
    loadCaseList: () => {},
    connect: () => {},
    alert: () => {},
  });
  api.initNewCase();
  const el = (id: string) => doc.getElementById(id) as FakeEl;
  const created = () => net.calls.find((c) => c.method === "POST" && c.url === "/cases");
  const open = async () => {
    await api.openNewCase();
    await flush();
    el("ncName").value = "Case name";
  };
  const calls = () => net.calls.map((c) => `${c.method} ${c.url}`);
  return { api, el, created, open, calls, net };
}

describe("New Case: optional case password", () => {
  it("sends the password when both boxes match", async () => {
    const h = harness();
    await h.open();
    h.el("ncPassword").value = "s3cret-pass";
    h.el("ncPasswordConfirm").value = "s3cret-pass";
    await h.api.createNewCase();
    expect(h.created()?.body?.password).toBe("s3cret-pass");
  });

  it("unlocks the new case for this browser session before linking a hunt client", async () => {
    const h = harness(HUNT);
    await h.open();
    h.el("ncHuntClient").value = "client-a-1";
    h.el("ncPassword").value = "s3cret-pass";
    h.el("ncPasswordConfirm").value = "s3cret-pass";
    await h.api.createNewCase();
    const order = h.calls().filter((c) => c.startsWith("POST"));
    expect(order).toEqual([
      "POST /cases",
      "POST /cases/INC-2026-001/unlock",
      "POST /cases/INC-2026-001/hunt/client",
    ]);
    const unlock = h.net.calls.find((c) => c.url === "/cases/INC-2026-001/unlock");
    expect(unlock?.body).toEqual({ password: "s3cret-pass", remember: false });
  });

  it("creates no request when the two passwords differ", async () => {
    const h = harness();
    await h.open();
    h.el("ncPassword").value = "s3cret-pass";
    h.el("ncPasswordConfirm").value = "s3cret-pasz";
    await h.api.createNewCase();
    expect(h.created()).toBeUndefined();
    expect(h.el("ncMsg").textContent).toMatch(/do not match/);
  });

  it("creates no request for a password under 6 characters", async () => {
    const h = harness();
    await h.open();
    h.el("ncPassword").value = "abc";
    h.el("ncPasswordConfirm").value = "abc";
    await h.api.createNewCase();
    expect(h.created()).toBeUndefined();
    expect(h.el("ncMsg").textContent).toMatch(/at least 6/);
  });

  it("a blank password sends none, and reopening the dialog clears typed passwords", async () => {
    const h = harness();
    await h.open();
    await h.api.createNewCase();
    expect(h.created()?.body?.password).toBeUndefined();
    expect(h.calls()).not.toContain("POST /cases/INC-2026-001/unlock");
    h.el("ncPassword").value = "left-over";
    h.el("ncPasswordConfirm").value = "left-over";
    await h.api.openNewCase();
    expect(h.el("ncPassword").value).toBe("");
    expect(h.el("ncPasswordConfirm").value).toBe("");
  });
});
