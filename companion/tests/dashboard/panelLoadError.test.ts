import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3502 — a failed panel load must not look like an empty panel.
//
// Eleven panels turned any error answer (HTTP 500, an un-retried 503, a 404, no answer) into an empty
// list: "no custody records", "nothing pending Presidio approval", no handoff checkpoints... Now a
// failure says so in the panel and keeps what was on screen; the empty sentence is shown only for a
// real empty answer. The shared line lives in js/dashboard-load-error.js (window.DfirLoadError).

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn>;
const ESC = ["dashboard-escape.js", "dashboard-values.js"];
const HELPER = "dashboard-load-error.js";

function load(file: string, extra: Record<string, unknown> = {}, withHelper = true, preload: string[] = []) {
  const p = fakePage();
  const api = loadDashboardModule<Api>(file, [...ESC, ...preload, ...(withHelper ? [HELPER] : [])], {
    ...p.globals,
    ...extra,
  });
  return { p, api };
}
const req = (p: ReturnType<typeof fakePage>, part: string, nth = -1): Pending => {
  const all = p.requests.filter((r) => r.url.includes(part));
  return all[nth < 0 ? all.length + nth : nth];
};
const boom = (r: Pending, status = 500) => r.answer({ error: "<img src=x onerror=alert(1)>" }, false, status);

describe("DfirLoadError helper (#3502)", () => {
  const helper = () => {
    const p = fakePage();
    const api = loadDashboardModule<{ DfirLoadError: Record<string, Fn> }>(HELPER, ESC, p.globals);
    return { p, h: api.DfirLoadError };
  };
  const res = (ok: boolean, status: number, d: unknown) => ({ r: { ok, status }, d });

  it("ok() accepts only an OK answer carrying the named array", () => {
    const { h } = helper();
    expect(h.ok(res(true, 200, { records: [] }), "records")).toBe(true);
    expect(h.ok(res(true, 200, { stats: 1 }), "records")).toBe(false);
    expect(h.ok(res(false, 500, { records: [] }), "records")).toBe(false);
    expect(h.ok({ r: null, d: null }, "records")).toBe(false);
    expect(h.ok(res(true, 200, null), "records")).toBe(false);
    expect(h.ok(res(true, 200, { any: 1 }))).toBe(true);
  });

  it("text() says load vs refresh and names the reason", () => {
    const { h } = helper();
    expect(h.text("the list", res(false, 503, null), false)).toBe("Could not load the list (HTTP 503).");
    expect(h.text("the list", res(false, 500, null), true)).toMatch(
      /^Could not refresh the list \(HTTP 500\)\. Showing the last successful load\.$/,
    );
    expect(h.text("the list", { r: null, d: null }, false)).toMatch(/the server did not answer/);
    expect(h.text("the list", res(true, 200, {}), false)).toMatch(/unexpected answer/);
  });

  it("read() never rejects: a network failure and a non-JSON body are values", async () => {
    const { p, h } = helper();
    const a = h.read("/x") as Promise<{ r: unknown; d: unknown }>;
    p.requests[0].fail();
    expect(await a).toEqual({ r: null, d: null });
  });

  it("show() escapes the server's message, Retry fires once until the next answer, clear() hides", () => {
    const { p, h } = helper();
    let calls = 0;
    h.show("errLine", "the list", res(false, 500, { error: "<b>x</b>" }), { onRetry: () => calls++ });
    expect(p.el("errLine").innerHTML).not.toContain("<b>");
    expect(p.el("errLine").innerHTML).toContain("Could not load the list (HTTP 500).");
    expect(p.el("errLine").style.display).toBe("block");
    const retry = p.el("errLineRetry") as unknown as { onclick: () => void; disabled: boolean };
    retry.onclick();
    retry.onclick();
    expect(calls).toBe(1);
    h.show("errLine", "the list", res(false, 500, null), { onRetry: () => calls++ });
    expect(retry.disabled).toBe(false);
    h.busy("errLine");
    retry.onclick();
    expect(calls).toBe(1);
    h.clear("errLine");
    expect(p.el("errLine").innerHTML).toBe("");
    expect(p.el("errLine").style.display).toBe("none");
  });
});

describe("chain of custody (#3502)", () => {
  const recs = (...paths: string[]) => ({
    records: paths.map((artifactPath, i) => ({
      artifactPath,
      event: "stored",
      sha256: `h${i}`,
      at: "2026-01-01",
    })),
  });
  const NONE = /No custody records/;
  const CUSTODY = { activityTimeAgo: () => "" };

  it("a failed first load says so and never 'No custody records'", async () => {
    const { p, api } = load("dashboard-custody.js", CUSTODY, true, ["dashboard-text.js"]);
    api.loadCustody("CASE-A");
    boom(req(p, "/custody"));
    await drainAll();
    expect(p.el("custodyPanel").innerHTML).not.toMatch(NONE);
    expect(p.el("custodyLoadErr").innerHTML).toMatch(/Could not load the custody records \(HTTP 500\)/);
    expect(p.el("custodyLoadErr").innerHTML).not.toContain("<img");
  });

  it("a malformed 200 is a failure, not an empty chain", async () => {
    const { p, api } = load("dashboard-custody.js", CUSTODY, true, ["dashboard-text.js"]);
    api.loadCustody("CASE-A");
    req(p, "/custody").answer({ nothing: true });
    await drainAll();
    expect(p.el("custodyPanel").innerHTML).not.toMatch(NONE);
    expect(p.el("custodyLoadErr").innerHTML).toMatch(/unexpected answer/);
  });

  it("a failed refresh keeps the records on screen and says it shows the last load", async () => {
    const { p, api } = load("dashboard-custody.js", CUSTODY, true, ["dashboard-text.js"]);
    api.loadCustody("CASE-A");
    req(p, "/custody").answer(recs("C:/ev/mem.raw"));
    await drainAll();
    const before = p.el("custodyPanel").innerHTML;
    expect(before).toContain("mem.raw");
    api.loadCustody("CASE-A");
    boom(req(p, "/custody"));
    await drainAll();
    expect(p.el("custodyPanel").innerHTML).toBe(before);
    expect(p.el("custodyLoadErr").innerHTML).toMatch(
      /Could not refresh the custody records.*last successful load/,
    );
    api.loadCustody("CASE-A");
    req(p, "/custody").answer(recs("C:/ev/disk.e01"));
    await drainAll();
    expect(p.el("custodyLoadErr").innerHTML).toBe("");
    expect(p.el("custodyPanel").innerHTML).toContain("disk.e01");
  });

  it("a real empty answer still says 'No custody records'", async () => {
    const { p, api } = load("dashboard-custody.js", CUSTODY, true, ["dashboard-text.js"]);
    api.loadCustody("CASE-A");
    req(p, "/custody").answer({ records: [] });
    await drainAll();
    expect(p.el("custodyPanel").innerHTML).toMatch(NONE);
  });

  it("a stale failure never overwrites a newer success, nor paints another case", async () => {
    const { p, api } = load("dashboard-custody.js", CUSTODY, true, ["dashboard-text.js"]);
    api.loadCustody("CASE-A");
    api.loadCustody("CASE-A");
    req(p, "/custody", 1).answer(recs("C:/ev/fresh.raw"));
    boom(req(p, "/custody", 0));
    await drainAll();
    expect(p.el("custodyLoadErr").innerHTML).toBe("");
    api.loadCustody("CASE-A");
    p.switchCase("CASE-B");
    boom(req(p, "/custody"));
    await drainAll();
    expect(p.el("custodyLoadErr").innerHTML).toBe("");
  });

  it("without the helper script an error answer keeps the records on screen", async () => {
    const { p, api } = load("dashboard-custody.js", CUSTODY, false, ["dashboard-text.js"]);
    api.loadCustody("CASE-A");
    req(p, "/custody").answer(recs("C:/ev/mem.raw"));
    await drainAll();
    api.loadCustody("CASE-A");
    boom(req(p, "/custody"));
    await drainAll();
    expect(p.el("custodyPanel").innerHTML).toContain("mem.raw");
  });
});

describe("Presidio approval queue (#3502)", () => {
  const pending = (...values: string[]) => ({
    pending: values.map((value) => ({ value, entityType: "PERSON", score: 0.9, category: "USER" })),
  });

  it("a failed load says so, with a Retry, instead of 'nothing pending'", async () => {
    const { p, api } = load("dashboard-presidio.js");
    api.loadPresidioPending("CASE-A");
    boom(req(p, "/presidio-pending"), 503);
    await drainAll();
    expect(p.el("presidioLoadErr").innerHTML).toMatch(
      /Could not load the Presidio approval queue \(HTTP 503\)/,
    );
    const retry = p.el("presidioLoadErrRetry") as unknown as { onclick: () => void };
    retry.onclick();
    retry.onclick();
    expect(p.urls().filter((u) => u.includes("/presidio-pending"))).toHaveLength(2);
    req(p, "/presidio-pending").answer(pending("jdoe"));
    await drainAll();
    expect(p.el("presidioLoadErr").innerHTML).toBe("");
    expect(p.el("presidioPending").innerHTML).toContain("jdoe");
  });

  it("a failed refresh keeps the pending values and the badge count (#3513: and says so)", async () => {
    const { p, api } = load("dashboard-presidio.js", {}, true, ["dashboard-presidio-badge.js"]);
    api.loadPresidioPending("CASE-A");
    req(p, "/presidio-pending").answer(pending("jdoe", "asmith"));
    await drainAll();
    const list = p.el("presidioPending").innerHTML;
    const badge = p.el("presidioPendingBadge").textContent;
    expect(badge).toContain("2");
    api.loadPresidioPending("CASE-A");
    boom(req(p, "/presidio-pending"));
    await drainAll();
    expect(p.el("presidioPending").innerHTML).toBe(list);
    expect(p.el("presidioPendingBadge").textContent).toBe(`${badge} · could not refresh`);
    expect(p.el("presidioLoadErr").innerHTML).toMatch(/Could not refresh the Presidio approval queue/);
  });

  it("a stale failure for a case left paints nothing, and a case switch clears the line", async () => {
    const { p, api } = load("dashboard-presidio.js");
    api.loadPresidioPending("CASE-A");
    boom(req(p, "/presidio-pending"));
    await drainAll();
    expect(p.el("presidioLoadErr").innerHTML).not.toBe("");
    p.switchCase("CASE-B");
    api.loadPresidioPending("CASE-B");
    expect(p.el("presidioLoadErr").innerHTML).toBe("");
    api.loadPresidioPending("CASE-B");
    p.switchCase("CASE-C");
    boom(req(p, "/presidio-pending"));
    await drainAll();
    expect(p.el("presidioLoadErr").innerHTML).toBe("");
  });
});

describe("handoff checkpoints (#3502)", () => {
  const cps = (...ids: string[]) => ({
    checkpoints: ids.map((id) => ({ id, publishedAt: "2026-12-01T08:00:00Z", publishedBy: "analyst" })),
  });

  it("a failed checkpoint list says so beside the picker, and keeps the list on a refresh", async () => {
    const { p, api } = load("dashboard-handoff.js");
    api.loadHandoff("CASE-A");
    boom(req(p, "/handoff/checkpoints"));
    await drainAll();
    expect(p.el("handoffCheckpointErr").innerHTML).toMatch(
      /Could not load the published checkpoints \(HTTP 500\)/,
    );

    (p.el("handoffCheckpointErrRetry") as unknown as { onclick: () => void }).onclick();
    req(p, "/handoff/checkpoints").answer(cps("cp-1"));
    await drainAll();
    expect(p.el("handoffCheckpointErr").innerHTML).toBe("");
    expect(p.el("handoffCheckpointSel").innerHTML).toContain("cp-1");

    api.loadHandoff("CASE-A");
    boom(req(p, "/handoff/checkpoints"));
    await drainAll();
    expect(p.el("handoffCheckpointSel").innerHTML).toContain("cp-1");
    expect(p.el("handoffCheckpointErr").innerHTML).toMatch(/Could not refresh the published checkpoints/);
  });

  it("an older checkpoint read never overwrites a newer one", async () => {
    const { p, api } = load("dashboard-handoff.js");
    api.loadHandoff("CASE-A");
    api.loadHandoff("CASE-A");
    req(p, "/handoff/checkpoints", 1).answer(cps("cp-new"));
    boom(req(p, "/handoff/checkpoints", 0));
    await drainAll();
    expect(p.el("handoffCheckpointErr").innerHTML).toBe("");
    expect(p.el("handoffCheckpointSel").innerHTML).toContain("cp-new");
  });
});

describe("collection request statuses (#3502)", () => {
  function setup() {
    const p = fakePage();
    const slot = {
      textContent: "",
      className: "",
      getAttribute: () => "host|mail|w1",
    };
    const doc = { ...(p.globals.document as object), querySelectorAll: () => [slot] };
    const api = loadDashboardModule<Api>("dashboard-collect-requests.js", [...ESC, HELPER], {
      ...p.globals,
      document: doc,
    });
    const refresh = () => {
      api.refreshCollectRequests();
      p.fireTimers();
    };
    return { p, slot, refresh };
  }

  it("a failed read says coverage is unknown, never 'not imported yet' or blank", async () => {
    const { p, slot, refresh } = setup();
    refresh();
    boom(req(p, "/collect-requests"));
    await drainAll();
    expect(slot.textContent).toMatch(/could not load/);
  });

  it("a failed refresh keeps the cached status and marks it as not refreshed", async () => {
    const { p, slot, refresh } = setup();
    refresh();
    req(p, "/collect-requests").answer({ requests: [{ requestKey: "host|mail|w1", status: "satisfied" }] });
    await drainAll();
    expect(slot.textContent).toBe("covered by a later import");
    refresh();
    boom(req(p, "/collect-requests"));
    await drainAll();
    expect(slot.textContent).toBe("covered by a later import · could not refresh");
  });
});

describe("collection request copy race (#3502 review)", () => {
  it("an older copy-click read cannot hide a newer failed refresh", async () => {
    const p = fakePage();
    const slot = { textContent: "", className: "", getAttribute: () => "host|mail|w1" };
    let clickFn: ((ev: unknown) => void) | null = null;
    const doc = {
      ...(p.globals.document as object),
      querySelectorAll: () => [slot],
      addEventListener: (_t: string, fn: (ev: unknown) => void) => (clickFn = fn),
    };
    const api = loadDashboardModule<Api>("dashboard-collect-requests.js", [...ESC, HELPER], {
      ...p.globals,
      document: doc,
      navigator: {},
    });
    api.initCollectRequests();
    const btn = { getAttribute: () => "host|mail|w1", textContent: "Copy", setAttribute: () => {} };
    // #3530: a Copy button exists only once render() has drawn the directives (and queued a refresh).
    api.refreshCollectRequests();
    clickFn!({ target: { closest: () => btn } });
    p.fireTimers();
    boom(req(p, "/collect-requests", 1));
    await drainAll();
    req(p, "/collect-requests", 0).answer({
      requests: [{ requestKey: "host|mail|w1", status: "satisfied" }],
    });
    await drainAll();
    expect(slot.textContent).toMatch(/could not load/);
  });
});

describe("Velociraptor client list (#3502)", () => {
  function setup() {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-velo-triage.js", [...ESC, HELPER], {
      ...p.globals,
      veloCaseId: () => p.el("caseId").value,
      veloEnabled: true,
    });
    return { p, api };
  }
  const inv = (...hosts: string[]) => ({
    updatedAt: "2026-12-01T08:00:00Z",
    clients: hosts.map((hostname, i) => ({ clientId: `C.${i}`, hostname })),
  });

  it("a failed read says so instead of 'no clients cached yet'", async () => {
    const { p, api } = setup();
    api.loadVeloClients();
    boom(req(p, "/velociraptor/clients"));
    await drainAll();
    expect(p.el("veloClientsMsg").textContent).toBe(
      "Could not load the Velociraptor client list (HTTP 500).",
    );
  });

  it("a failed refresh keeps the client picker list", async () => {
    const { p, api } = setup();
    api.loadVeloClients();
    req(p, "/velociraptor/clients").answer(inv("WS-01"));
    await drainAll();
    expect(p.el("veloMonClientList").innerHTML).toContain("WS-01");
    api.loadVeloClients();
    boom(req(p, "/velociraptor/clients"));
    await drainAll();
    expect(p.el("veloMonClientList").innerHTML).toContain("WS-01");
    expect(p.el("veloClientsMsg").textContent).toMatch(/Could not refresh the Velociraptor client list/);
  });
});

describe("attacker sessions (#3502)", () => {
  const DEFER = { skip: () => false, onReset: () => {}, actionLive: () => () => true };
  function setup() {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-sessions.js", [...ESC, HELPER], {
      ...p.globals,
      DfirPanelDefer: DEFER,
    });
    return { p, api };
  }

  it("a failed read says so, never 'No attacker sessions', and Retry reloads", async () => {
    const { p, api } = setup();
    api.loadSessions("CASE-A");
    boom(req(p, "/sessions"));
    await drainAll();
    expect(p.el("sessions").innerHTML).not.toMatch(/No attacker sessions/);
    expect(p.el("sessionsLoadErr").innerHTML).toMatch(/Could not load the attacker sessions \(HTTP 500\)/);
    (p.el("sessionsLoadErrRetry") as unknown as { onclick: () => void }).onclick();
    req(p, "/sessions").answer({ sessions: [] });
    await drainAll();
    expect(p.el("sessionsLoadErr").innerHTML).toBe("");
    expect(p.el("sessions").innerHTML).toMatch(/No attacker sessions/);
  });

  it("an older read never paints over a newer one", async () => {
    const { p, api } = setup();
    api.loadSessions("CASE-A");
    api.loadSessions("CASE-A");
    req(p, "/sessions", 1).answer({ sessions: [] });
    boom(req(p, "/sessions", 0));
    await drainAll();
    expect(p.el("sessionsLoadErr").innerHTML).toBe("");
  });
});

describe("MCP report history (#3502)", () => {
  it("a failed read says so instead of '(none yet)'", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-mcp.js", [...ESC, HELPER], p.globals);
    api.loadMcpRun();
    boom(req(p, "/mcp/reports"));
    await drainAll();
    expect(p.el("mcpReportCount").textContent).toBe("");
    expect(p.el("mcpReportList").textContent).toBe("Could not load the MCP report history (HTTP 500).");
  });
});

describe("intel retirement review (#3502)", () => {
  it("a failed read says so (with Retry) instead of 'no finding to review'", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-intel-retirement.js", [...ESC, HELPER], p.globals);
    api.loadIntelRetirement("CASE-A");
    expect(p.el("intelRetirementPanel").innerHTML).toMatch(/Loading/);
    boom(req(p, "/intel-retirement"));
    await drainAll();
    expect(p.el("intelRetirementPanel").innerHTML).not.toMatch(/No finding rests/);
    expect(p.el("intelRetirementPanel").innerHTML).toMatch(
      /Could not load the intel retirement review \(HTTP 500\)/,
    );
    (p.el("intelRetirementPanelRetry") as unknown as { onclick: () => void }).onclick();
    req(p, "/intel-retirement").answer({ items: [], stillActionable: 0, at: "" });
    await drainAll();
    expect(p.el("intelRetirementPanel").innerHTML).toMatch(/No finding rests/);
  });

  it("without the helper a failure still says it could not load", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-intel-retirement.js", ESC, p.globals);
    api.loadIntelRetirement("CASE-A");
    boom(req(p, "/intel-retirement"));
    await drainAll();
    expect(p.el("intelRetirementPanel").textContent).toMatch(/Could not load/);
  });
});

describe("remediation boundaries (#3502)", () => {
  const bnd = (host: string) => ({
    boundaries: [
      {
        id: "b1",
        host,
        status: "unreviewed",
        artifact: { kind: "path", value: "C:/x/evil.exe" },
        remediatedAt: "2026-12-01T08:00",
        windowHours: 168,
        receipts: [],
      },
    ],
  });

  it("a failed read says so, never 'No remediation boundary declared'", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-remediation.js", [...ESC, HELPER], p.globals);
    api.loadRemediation("CASE-A");
    boom(req(p, "/remediation"));
    await drainAll();
    expect(p.el("remediationPanel").innerHTML).not.toMatch(/No remediation boundary declared/);
    expect(p.el("remediationLoadErr").innerHTML).toMatch(
      /Could not load the remediation boundaries \(HTTP 500\)/,
    );
  });

  it("a failed same-case reload keeps the boundaries and does not rebuild the panel", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-remediation.js", [...ESC, HELPER], p.globals);
    api.loadRemediation("CASE-A");
    req(p, "/remediation").answer(bnd("WS-042"));
    await drainAll();
    const before = p.el("remediationPanel").innerHTML;
    expect(before).toContain("WS-042");
    api.loadRemediation("CASE-A", true);
    boom(req(p, "/remediation"));
    await drainAll();
    expect(p.el("remediationPanel").innerHTML).toBe(before);
    expect(p.el("remediationLoadErr").innerHTML).toMatch(/Could not refresh the remediation boundaries/);
  });
});

describe("remediation Retry keeps the declare form (#3502 review)", () => {
  it("Retry after a failed first load does not rebuild the panel before the answer", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-remediation.js", [...ESC, HELPER], p.globals);
    api.loadRemediation("CASE-A");
    boom(req(p, "/remediation"));
    await drainAll();
    p.el("remediationPanel").innerHTML += "<!--analyst draft-->";
    const before = p.el("remediationPanel").innerHTML;
    (p.el("remediationLoadErrRetry") as unknown as { onclick: () => void }).onclick();
    expect(p.el("remediationPanel").innerHTML).toBe(before);
    boom(req(p, "/remediation"));
    await drainAll();
    expect(p.el("remediationPanel").innerHTML).toBe(before);
  });
});

describe("dashboard view presets (#3502)", () => {
  it("a failed read keeps the views and says so in the menu", async () => {
    const p = fakePage("");
    const views = [{ id: "triage", name: "Triage", builtIn: true }];
    const sandboxExtra = {
      DASHBOARD_VIEWS: views,
      DfirState: { ...(p.globals.DfirState as object), activeView: () => null },
    };
    const api = loadDashboardModule<Api & { DASHBOARD_VIEWS: unknown[] }>(
      "dashboard-view-presets.js",
      [...ESC, HELPER],
      {
        ...p.globals,
        ...sandboxExtra,
      },
    );
    const done = api.loadDashboardViews() as Promise<unknown>;
    boom(req(p, "/dashboard-views"));
    await done.catch(() => {});
    await drainAll();
    expect(api.DASHBOARD_VIEWS).toEqual(views);
    expect(p.el("dashViewMenu").innerHTML).toContain("Triage");
    expect(p.el("dashViewMenu").innerHTML).toMatch(/Could not refresh the saved views \(HTTP 500\)/);
  });
});

describe("dashboard views editor (#3502)", () => {
  it("a failed read keeps the picker and the template choices, and says so", async () => {
    const p = fakePage();
    p.el("dvPicker").innerHTML = '<option value="triage">Triage (built-in)</option>';
    p.el("dvReportTemplate").innerHTML = '<option value="std">Standard</option>';
    const api = loadDashboardModule<Api>("dashboard-views-editor.js", [...ESC, HELPER], p.globals);
    const done = api.loadDashboardViewsEditor() as Promise<unknown>;
    boom(req(p, "/report-templates"));
    await drainAll();
    boom(req(p, "/dashboard-views"));
    await done;
    expect(p.el("dvPicker").innerHTML).toContain("Triage");
    expect(p.el("dvReportTemplate").innerHTML).toContain("Standard");
    expect(p.el("dvMsg").textContent).toBe("Could not load the saved views (HTTP 500).");
  });
});

describe("views editor keeps a saved template when the choices fail (#3502 review)", () => {
  it("the view's template id stays selectable, so an unrelated save does not drop it", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-views-editor.js", [...ESC, HELPER], {
      ...p.globals,
      SECTION_DEFS: [],
    });
    const done = api.loadDashboardViewsEditor() as Promise<unknown>;
    boom(req(p, "/report-templates"));
    await drainAll();
    req(p, "/dashboard-views").answer({
      views: [{ id: "lead", name: "Lead", reportTemplateId: "exec-brief" }],
    });
    await done;
    expect(p.el("dvReportTemplate").innerHTML).toContain('value="exec-brief"');
    expect(p.el("dvReportTemplate").value).toBe("exec-brief");
  });
});

describe("fallbacks and kept history (#3502 final pass)", () => {
  it("MCP: a failed refresh keeps this case's report history and still opens the imported report", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-mcp.js", [...ESC, HELPER], p.globals);
    api.loadMcpRun();
    req(p, "/mcp/reports").answer({
      reports: [{ id: "r1", importedAt: "2026-12-01T08:00:00Z", server: "s", tool: "t" }],
    });
    await drainAll();
    expect(p.el("mcpReportList").children).toHaveLength(1);
    api.loadMcpRun();
    boom(req(p, "/mcp/reports"));
    await drainAll();
    expect(p.el("mcpReportList").children).toHaveLength(1);
    expect(p.el("mcpReportCount").textContent).toBe("(could not refresh)");
  });

  it("intel retirement without the helper: a network failure never leaves 'Loading…' up", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-intel-retirement.js", ESC, p.globals);
    api.loadIntelRetirement("CASE-A");
    req(p, "/intel-retirement").fail();
    await drainAll();
    expect(p.el("intelRetirementPanel").textContent).toMatch(/Could not load/);
  });

  it("Velociraptor without the helper: a failed first read is not 'no clients cached yet'", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-velo-triage.js", ESC, {
      ...p.globals,
      veloCaseId: () => p.el("caseId").value,
      veloEnabled: true,
    });
    api.loadVeloClients();
    boom(req(p, "/velociraptor/clients"));
    await drainAll();
    expect(p.el("veloClientsMsg").textContent).toMatch(/Could not load/);
  });

  it("views editor: with a healthy template list a deleted template is not re-added", async () => {
    const p = fakePage();
    const api = loadDashboardModule<Api>("dashboard-views-editor.js", [...ESC, HELPER], {
      ...p.globals,
      SECTION_DEFS: [],
    });
    const done = api.loadDashboardViewsEditor() as Promise<unknown>;
    req(p, "/report-templates").answer([{ id: "std", name: "Standard" }]);
    await drainAll();
    req(p, "/dashboard-views").answer({ views: [{ id: "lead", name: "Lead", reportTemplateId: "gone" }] });
    await done;
    expect(p.el("dvReportTemplate").innerHTML).not.toContain('value="gone"');
  });
});
