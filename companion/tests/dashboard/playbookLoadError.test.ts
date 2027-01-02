import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3494 — a failed playbook load must not look like an empty playbook.
//
// On a large case, right after a restart, GET /playbook can fail (it runs a whole-case sync first).
// The panel turned any error answer into an empty list and said "No tasks yet — run synthesis", so an
// analyst whose tasks were safely on disk saw their playbook apparently wiped. Now "No tasks yet" is
// shown only when the server really answers with zero tasks; until then the panel says it is loading,
// and a failure says so in its own line, keeping any tasks already on screen untouched.

type Api = { loadPlaybook(c: string): void };

function setup(extra: Record<string, unknown> = {}, withHelper = true) {
  const p = fakePage();
  const preload = ["dashboard-escape.js", "dashboard-values.js"];
  if (withHelper) preload.push("dashboard-playbook-load-error.js");
  const api = loadDashboardModule<Api>("dashboard-playbook.js", preload, {
    ...p.globals,
    VHS_SEV_RANK: {},
    ...extra,
  });
  return { p, api };
}
const tasks = (...titles: string[]) => ({
  tasks: titles.map((title, i) => ({ id: `t${i}`, title, status: "todo" })),
  stats: null,
  control: null,
});
const NO_TASKS = /No tasks yet/;

describe("playbook load failures (#3494)", () => {
  it("says why the language hunts could not be read, and keeps the cards on screen", async () => {
    const shown: unknown[] = [];
    const { p, api } = setup({ setPlaybookLanguageHunts: (h: unknown) => shown.push(h) });
    api.loadPlaybook("CASE-A");
    p.requests[0].answer({ ...tasks("collect memory"), languageHuntSuggestions: [{ taskId: "t0" }] });
    await drainAll();
    const before = shown.length;
    api.loadPlaybook("CASE-A");
    p.requests[1].answer({ ...tasks("collect memory"), languageHuntError: "hunts file unreadable" });
    await drainAll();
    expect(p.el("pbHuntMsg").textContent).toBe("hunts file unreadable");
    expect(shown).toHaveLength(before); // not replaced with nothing
  });

  it("while the first load is out the panel says it is loading, not 'No tasks yet'", () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    expect(p.el("pbList").innerHTML).not.toMatch(NO_TASKS);
    expect(p.el("pbList").innerHTML).toMatch(/Loading the playbook/);
  });

  it("an error answer on a fresh load shows a load error, never 'No tasks yet'", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    p.requests[0].answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(p.el("pbList").innerHTML).not.toMatch(NO_TASKS);
    expect(p.el("pbLoadErr").innerHTML).toMatch(/Could not load the playbook/);
    expect(p.el("pbLoadErr").innerHTML).toContain("500");
  });

  it("a network failure shows the same load error", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    p.requests[0].fail();
    await drainAll();
    expect(p.el("pbList").innerHTML).not.toMatch(NO_TASKS);
    expect(p.el("pbLoadErr").innerHTML).toMatch(/Could not load the playbook/);
  });

  it("a 200 without a task array is an error, not an empty playbook", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    p.requests[0].answer({ stats: null });
    await drainAll();
    expect(p.el("pbList").innerHTML).not.toMatch(NO_TASKS);
    expect(p.el("pbLoadErr").innerHTML).toMatch(/Could not load the playbook/);
  });

  it("a failed refresh keeps the tasks on screen untouched (an edit in progress survives)", async () => {
    const sync: unknown[] = [];
    const { p, api } = setup({ containmentSyncPlaybook: (t: unknown) => sync.push(t) });
    api.loadPlaybook("CASE-A");
    p.requests[0].answer(tasks("collect memory"));
    await drainAll();
    expect(p.el("pbList").innerHTML).toContain("collect memory");
    expect(sync).toHaveLength(1);
    p.el("pbList").innerHTML += "<!--analyst is typing-->"; // stands in for live DOM state
    const before = p.el("pbList").innerHTML;
    api.loadPlaybook("CASE-A");
    p.requests[1].answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(p.el("pbList").innerHTML).toBe(before); // list not rebuilt
    expect(p.el("pbLoadErr").innerHTML).toMatch(/Could not refresh the playbook/);
    expect(p.el("pbLoadErr").innerHTML).toMatch(/last successful load/);
    expect(sync).toHaveLength(1); // containment never told the playbook is empty
  });

  it("Retry reloads once even when pressed twice, and a success clears the error", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    p.requests[0].answer({ error: "boom" }, false, 500);
    await drainAll();
    const retry = p.el("pbLoadRetry") as unknown as { onclick: () => void; disabled: boolean };
    retry.onclick();
    retry.onclick();
    expect(p.urls().filter((u) => u.endsWith("/playbook"))).toHaveLength(2);
    expect(retry.disabled).toBe(true);
    p.requests[1].answer(tasks("collect memory"));
    await drainAll();
    expect(p.el("pbList").innerHTML).toContain("collect memory");
    expect(p.el("pbLoadErr").innerHTML).toBe("");
  });

  it("a real empty answer still says 'No tasks yet', and clears older rows", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    p.requests[0].answer(tasks("old task"));
    await drainAll();
    api.loadPlaybook("CASE-A");
    p.requests[1].answer(tasks());
    await drainAll();
    expect(p.el("pbList").innerHTML).toMatch(NO_TASKS);
    expect(p.el("pbList").innerHTML).not.toContain("old task");
  });

  it("a stale failure neither overwrites a newer success nor paints another case", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    api.loadPlaybook("CASE-A");
    p.requests[1].answer(tasks("fresh"));
    p.requests[0].answer({ error: "late" }, false, 500);
    await drainAll();
    expect(p.el("pbLoadErr").innerHTML).toBe("");
    expect(p.el("pbList").innerHTML).toContain("fresh");

    api.loadPlaybook("CASE-A");
    p.switchCase("CASE-B");
    p.requests[2].answer({ error: "for A" }, false, 500);
    await drainAll();
    expect(p.el("pbLoadErr").innerHTML).toBe("");
  });

  it("after a real empty answer, a failed refresh does not show 'No tasks yet' (#3494 review)", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    p.requests[0].answer(tasks());
    await drainAll();
    expect(p.el("pbList").innerHTML).toMatch(NO_TASKS);
    api.loadPlaybook("CASE-A");
    p.requests[1].answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(p.el("pbList").innerHTML).not.toMatch(NO_TASKS);
    expect(p.el("pbLoadErr").innerHTML).toMatch(/Could not refresh the playbook/);
  });

  it("without the helper script an error answer still keeps the tasks on screen (#3494 review)", async () => {
    const sync: unknown[] = [];
    const { p, api } = setup({ containmentSyncPlaybook: (t: unknown) => sync.push(t) }, false);
    api.loadPlaybook("CASE-A");
    p.requests[0].answer(tasks("collect memory"));
    await drainAll();
    api.loadPlaybook("CASE-A");
    p.requests[1].answer({ error: "boom" }, false, 500);
    await drainAll();
    expect(p.el("pbList").innerHTML).toContain("collect memory");
    expect(sync).toHaveLength(1);
  });

  it("the server's message is escaped", async () => {
    const { p, api } = setup();
    api.loadPlaybook("CASE-A");
    p.requests[0].answer({ error: "<img src=x onerror=alert(1)>" }, false, 500);
    await drainAll();
    expect(p.el("pbLoadErr").innerHTML).not.toContain("<img");
  });
});
