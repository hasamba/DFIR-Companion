// A background read waits for a free lane, so it can run after the analyst has left its case. One
// queued without its case id still ran: it made the left case the owner of the second-look leads
// again, and that case's leads were drawn on the case on screen.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

describe("second-look leads queued during a case switch", () => {
  it("are not read once another case is on screen", async () => {
    const p = fakePage();
    const queue: { caseId?: string; fn: () => unknown }[] = [];
    const api = loadDashboardModule<{ initSecondLook(): void }>(
      "dashboard-second-look.js",
      ["dashboard-escape.js", "dashboard-second-look-leads.js"],
      {
        ...p.globals,
        // js/dashboard-background-reads.js: a read given a case id is dropped when that case is not
        // on screen at the time a lane is free.
        dfirBackgroundRead: (_key: string, fn: () => unknown, caseId?: string) => queue.push({ caseId, fn }),
      },
    );
    api.initSecondLook();
    p.open("CASE-B", api);
    p.open("CASE-A", api);
    for (const read of queue.splice(0)) if (!read.caseId || read.caseId === p.el("caseId").value) read.fn();
    await drainAll();
    expect(p.urls().filter((u) => u.includes("CASE-B"))).toEqual([]);
    expect(p.urls().filter((u) => u.includes("CASE-A/second-look/leads"))).toHaveLength(1);
  });

  it("draw nothing when they answer after the switch and before the next case's read", async () => {
    const p = fakePage();
    const api = loadDashboardModule<{ loadSecondLookLeads(id: string): Promise<void> }>(
      "dashboard-second-look-leads.js",
      ["dashboard-escape.js"],
      p.globals,
    );
    const load = api.loadSecondLookLeads("CASE-A");
    p.switchCase("CASE-B", api);
    p.el("secondLookLeads").innerHTML = "";
    p.requests[0].answer({ leads: [{ id: "aaaa", request: "alpha lead", trackable: true, task: null }] });
    await load;
    await drainAll();
    expect(p.el("secondLookLeads").innerHTML).toBe("");
  });
});
