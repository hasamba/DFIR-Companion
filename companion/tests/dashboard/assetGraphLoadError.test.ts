import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3634 — a failed asset-graph read (HTTP 500, a server-busy 503 after the dashboard's retries, the
// server not answering, a malformed body) painted "No assets yet", the screen of a case with no
// assets. A failure now says so in the panel with a Retry, keeps this case's last good graph on a
// refresh, and still never leaves another case's graph on screen (#2900).

interface Api {
  loadAssetGraph(caseId: string): void;
  hasAssetGraph(): boolean;
  assetGraphAssets(): { name: string }[];
  renderAssetGraph(): void;
}

const graph = (name: string) => ({
  assets: [{ id: `host:${name}`, name, type: "host", compromised: true }],
  iocs: [],
  edges: [],
});
const EMPTY = /No assets yet/;
const ERR = "assetGraphLoadErr";

function setup(withHelper = true) {
  const p = fakePage("CASE-A");
  p.globals.DfirTimelineView = { timeQuery: () => "" };
  const api = loadDashboardModule<Api>(
    "dashboard-asset-graph.js",
    ["dashboard-escape.js", ...(withHelper ? ["dashboard-load-error.js"] : [])],
    p.globals,
  );
  const last = (): Pending => p.requests[p.requests.length - 1];
  return { p, api, last };
}

describe("asset graph load failure (#3634)", () => {
  it("a failed first load shows a load error with Retry, not the empty state", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer({ error: "<img src=x onerror=alert(1)>" }, false, 503);
    await drainAll();
    expect(p.el("assetGraph").innerHTML).not.toMatch(EMPTY);
    const line = p.el(ERR).innerHTML;
    expect(line).toMatch(/Could not load the asset graph \(HTTP 503\)/);
    expect(line).toContain("Retry");
    expect(line).not.toContain("<img");
    expect(api.hasAssetGraph()).toBe(false);
  });

  it("the server not answering is a load error too", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().fail();
    await drainAll();
    expect(p.el("assetGraph").innerHTML).not.toMatch(EMPTY);
    expect(p.el(ERR).innerHTML).toMatch(/the server did not answer/);
  });

  it("a malformed 200 is an error, not an empty case", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer({ assets: [{ id: "host:x", name: "x", type: "host" }] }); // no edges array
    await drainAll();
    expect(p.el("assetGraph").innerHTML).not.toMatch(EMPTY);
    expect(p.el(ERR).innerHTML).toMatch(/unexpected answer/);
    expect(api.hasAssetGraph()).toBe(false);
  });

  it("a redraw after the failure (a layer toggle) does not bring back 'No assets yet'", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer({ error: "boom" }, false, 500);
    await drainAll();
    api.renderAssetGraph();
    expect(p.el("assetGraph").innerHTML).not.toMatch(EMPTY);
  });

  it("Retry reloads, and a good answer clears the error", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer({ error: "boom" }, false, 500);
    await drainAll();
    (p.el(`${ERR}Retry`) as unknown as { onclick: () => void }).onclick();
    expect(p.requests.length).toBe(2);
    last().answer(graph("a-host"));
    await drainAll();
    expect(api.assetGraphAssets().map((a) => a.name)).toEqual(["a-host"]);
    expect(p.el(ERR).style.display).toBe("none");
  });

  it("a good answer after a failure clears the 'Not loaded' text before the graph draws", async () => {
    const p = fakePage("CASE-A");
    p.globals.DfirTimelineView = { timeQuery: () => "" };
    let renders = 0;
    // The graph library draws into the container without clearing it, so text left there would sit
    // over the drawing.
    p.globals.DfirGraphView = {
      createGraphView: () => ({ cy: null, loadView() {}, render: () => renders++, destroy() {} }),
    };
    const api = loadDashboardModule<Api>(
      "dashboard-asset-graph.js",
      ["dashboard-escape.js", "dashboard-load-error.js"],
      p.globals,
    );
    api.loadAssetGraph("CASE-A");
    p.requests[0].answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(p.el("assetGraph").innerHTML).toMatch(/Not loaded/);
    api.loadAssetGraph("CASE-A");
    p.requests[1].answer(graph("a-host"));
    await drainAll();
    expect(renders).toBe(1);
    expect(p.el("assetGraph").innerHTML).toBe("");
  });

  it("a real empty answer still shows 'No assets yet' and no error", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer({ assets: [], iocs: [], edges: [] });
    await drainAll();
    expect(p.el("assetGraph").innerHTML).toMatch(EMPTY);
    expect(p.el(ERR).innerHTML).toBe("");
  });

  it("a failed refresh of the same case keeps the last good graph and says so", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer(graph("a-host"));
    await drainAll();
    api.loadAssetGraph("CASE-A"); // time filter change / live push / Refresh
    last().answer({ error: "busy" }, false, 503);
    await drainAll();
    expect(api.assetGraphAssets().map((a) => a.name)).toEqual(["a-host"]);
    expect(p.el(ERR).innerHTML).toMatch(/Could not refresh the asset graph \(HTTP 503\)/);
  });

  it("a failed load after a switch never shows the previous case's graph", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer(graph("a-host"));
    await drainAll();
    p.switchCase("CASE-B");
    api.loadAssetGraph("CASE-B");
    last().answer({ error: "busy" }, false, 503);
    await drainAll();
    expect(api.hasAssetGraph()).toBe(false);
    expect(p.el("assetGraph").innerHTML).not.toContain("a-host");
    expect(p.el("assetList").innerHTML).not.toContain("a-host");
    expect(p.el(ERR).innerHTML).toMatch(/Could not load the asset graph/);
  });

  it("case A's load error is gone the moment case B's load starts", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    last().answer({ error: "boom" }, false, 500);
    await drainAll();
    p.switchCase("CASE-B");
    api.loadAssetGraph("CASE-B");
    expect(p.el(ERR).innerHTML).toBe("");
    expect(p.el("assetGraph").innerHTML).not.toMatch(/Not loaded/);
  });

  it("a failure for a case no longer on screen paints no error", async () => {
    const { p, api, last } = setup();
    api.loadAssetGraph("CASE-A");
    p.switchCase("");
    last().answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(p.el(ERR).innerHTML).toBe("");
  });

  it("without the shared helper a failure still is not the empty state", async () => {
    const { p, api, last } = setup(false);
    api.loadAssetGraph("CASE-A");
    last().answer("<html>Bad gateway</html>", false, 502);
    await drainAll();
    expect(p.el("assetGraph").innerHTML).not.toMatch(EMPTY);
    expect(api.hasAssetGraph()).toBe(false);
  });
});
