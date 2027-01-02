import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import {
  FakeDocument,
  type FakeEl,
  type FetchCall,
  flush,
  type Route,
  routedFetch,
} from "./serverSetsFakeDom.js";

// #3143: saving a server set (or making one the default) must refresh what the dashboard offers
// straight away — the open case's Push menu, the no-case default flags, and the Import-case
// chooser's "From DFIR-IRIS" — without a reconnect or a page reload.

interface Api {
  initCaseServers(): void;
  initServerSets(): void;
  loadServerSets(): Promise<void>;
  refreshCaseServers(caseId?: string): Promise<void>;
  setDefaultServerTools(health: Record<string, unknown>): void;
  openServerSetEditor(set: Record<string, unknown> | null, opts?: Record<string, unknown>): void;
}

type Routes = Record<string, Route | ((call: FetchCall) => Route | Promise<Route>)>;

const SET = { id: "s1", name: "Default", revision: 1, usedBy: 1 };
const LIST = {
  defaultId: "s1",
  sets: [SET, { id: "s2", name: "Lab", revision: 1, usedBy: 0 }],
  editable: true,
};

function markup(doc: FakeDocument): void {
  doc.add("div", "serverSetsList", "serverSetsMsg", "sseMsg", "sseTestResult", "serverSetEditorOverlay");
  doc.add("span", "sseTestIrisResult", "sseTestTsResult", "sseTestVeloResult");
  doc.add("h3", "serverSetEditorTitle");
  doc.add(
    "button",
    "serverSetAddBtn",
    "sseSave",
    "sseTest",
    "sseClose",
    "sseTestIris",
    "sseTestTs",
    "sseTestVelo",
  );
  doc.add("input", "sseName", "sseIrisUrl", "sseIrisKey", "sseTsUrl", "sseVeloConfig", "caseId");
  doc.add("span", "caseServersPickMsg", "caseServersConfirmMsg", "caseServersCurrent");
  doc.add(
    "div",
    "caseServersRow",
    "caseServersPickOverlay",
    "caseServersConfirmOverlay",
    "caseServersConfirmList",
  );
  doc.add("button", "caseServersChangeBtn", "caseServersPickApply", "caseServersPickCancel");
  doc.add("button", "caseServersConfirmBtn", "caseServersConfirmCancel");
  doc.add("h3", "caseServersConfirmTitle");
  doc.add("p", "caseServersConfirmNote");
  doc.add("select", "caseServersPick");
  const { pushSelect } = doc.add("select", "pushSelect");
  const placeholder = doc.createElement("option");
  placeholder.value = "";
  pushSelect.appendChild(placeholder);
}

function load(routes: Routes) {
  const doc = new FakeDocument();
  markup(doc);
  const net = routedFetch({ "GET /server-sets": { body: LIST }, ...routes });
  let irisRefreshes = 0;
  const api = loadDashboardModule<Api>(
    "dashboard-case-servers.js",
    ["dashboard-busy-button.js", "dashboard-server-sets.js"],
    {
      document: doc,
      fetch: net.fetch,
      confirm: () => true,
      veloEnabled: false,
      applyVeloEnabled: () => {},
      loadCaseList: () => {},
      refreshIrisImportOption: () => void irisRefreshes++,
    },
  );
  api.initCaseServers();
  api.initServerSets();
  const el = (id: string) => doc.getElementById(id) as FakeEl;
  const pushValues = () => el("pushSelect").options.map((o) => o.value);
  return { api, doc, net, el, pushValues, irisRefreshes: () => irisRefreshes };
}

function saveSet(el: (id: string) => FakeEl, api: Api) {
  api.openServerSetEditor(SET);
  el("sseIrisUrl").value = "https://iris.example.invalid";
  el("sseIrisKey").value = "synthetic-key";
  el("sseSave").click();
}

describe("saving a server set refreshes the dashboard (#3143)", () => {
  it("the open case's Push menu gains IRIS after a save, without a reconnect", async () => {
    let tools: string[] = [];
    const { api, el, net, pushValues, irisRefreshes } = load({
      "GET /cases/C1/server-set": () => ({ body: { setId: "s1", name: "Default", tools } }),
      "PUT /server-sets/s1": { body: SET },
    });
    el("caseId").value = "C1";
    await api.refreshCaseServers("C1");
    expect(pushValues()).toEqual([""]);

    tools = ["iris"];
    saveSet(el, api);
    await flush();
    expect(pushValues()).toEqual(["", "iris"]);
    expect(net.calls.filter((c) => c.url === "/cases/C1/server-set")).toHaveLength(2);
    expect(irisRefreshes()).toBe(1);
  });

  it("removing IRIS from the open case's set removes the Push item", async () => {
    let tools = ["iris"];
    const { api, el, pushValues } = load({
      "GET /cases/C1/server-set": () => ({ body: { setId: "s1", name: "Default", tools } }),
      "PUT /server-sets/s1": { body: SET },
    });
    el("caseId").value = "C1";
    await api.refreshCaseServers("C1");
    expect(pushValues()).toEqual(["", "iris"]);

    tools = [];
    saveSet(el, api);
    await flush();
    expect(pushValues()).toEqual([""]);
  });

  it("with no case open, a save re-reads the default set's flags from /health", async () => {
    const { api, el, net, pushValues } = load({
      "GET /health": { body: { irisEnabled: true, timesketchEnabled: true, velociraptorEnabled: false } },
      "PUT /server-sets/s1": { body: SET },
    });
    api.setDefaultServerTools({});
    expect(pushValues()).toEqual([""]);

    saveSet(el, api);
    await flush();
    expect(net.calls.some((c) => c.url === "/health")).toBe(true);
    expect(pushValues()).toEqual(["", "iris", "timesketch", "timesketch-super"]);
  });

  it("Make default refreshes the default flags and the IRIS import option", async () => {
    const { api, el, net, pushValues, irisRefreshes } = load({
      "GET /health": { body: { irisEnabled: true } },
      "POST /server-sets/s2/default": { body: {} },
    });
    await api.loadServerSets();
    const labRow = el("serverSetsList").children[1];
    const makeDefault = labRow.querySelectorAll("button").find((b) => /default/i.test(b.textContent));
    expect(makeDefault, "the Lab row offers Make default").toBeDefined();
    makeDefault?.click();
    await flush();
    expect(net.calls.some((c) => c.method === "POST" && c.url === "/server-sets/s2/default")).toBe(true);
    expect(pushValues()).toEqual(["", "iris"]);
    expect(irisRefreshes()).toBe(1);
  });

  it("a failed save refreshes nothing", async () => {
    const { api, el, net, irisRefreshes } = load({
      "PUT /server-sets/s1": { status: 400, body: { error: "bad" } },
    });
    saveSet(el, api);
    await flush();
    expect(net.calls.some((c) => c.url === "/health")).toBe(false);
    expect(irisRefreshes()).toBe(0);
  });

  it("a failed /health read says so in the Settings message line", async () => {
    const { api, el } = load({
      "GET /health": { status: 500, body: { error: "down" } },
      "PUT /server-sets/s1": { body: SET },
    });
    saveSet(el, api);
    await flush();
    expect(el("serverSetsMsg").textContent).toMatch(/could not refresh/i);
  });
});

describe("refreshIrisImportOption (#3143)", () => {
  function loadTickets(configured: () => boolean, status: () => number = () => 200) {
    const doc = new FakeDocument();
    const { importCaseIris } = doc.add("button", "importCaseIris");
    importCaseIris.style.display = "none";
    const net = routedFetch({
      "GET /iris/status": () => ({ status: status(), body: { configured: configured() } }),
    });
    const api = loadDashboardModule<{ refreshIrisImportOption(): Promise<void> }>(
      "dashboard-tickets.js",
      [],
      {
        document: doc,
        fetch: net.fetch,
      },
    );
    return { api, button: importCaseIris };
  }

  it("shows From DFIR-IRIS when IRIS becomes configured, and hides it again when it is removed", async () => {
    let on = true;
    const { api, button } = loadTickets(() => on);
    await api.refreshIrisImportOption();
    expect(button.style.display).toBe("");
    on = false;
    await api.refreshIrisImportOption();
    expect(button.style.display).toBe("none");
  });

  it("a failed status read keeps a working From DFIR-IRIS and reports the failure", async () => {
    let code = 200;
    const { api, button } = loadTickets(
      () => code === 200,
      () => code,
    );
    await api.refreshIrisImportOption();
    expect(button.style.display).toBe("");
    code = 401;
    await expect(api.refreshIrisImportOption()).rejects.toThrow(/HTTP 401/);
    expect(button.style.display).toBe("");
  });
});
