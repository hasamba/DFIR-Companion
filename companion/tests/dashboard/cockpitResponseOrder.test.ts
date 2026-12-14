// #3620: cockpit refreshes now wait for a lane in the page's request cap, so two refreshes can be
// answered out of order. Only the newest refresh may paint: an older answer (or an older failure)
// arriving after it must not replace the newer cockpit.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  loadCockpit: (caseId?: string) => Promise<void>;
}

const snap = (phase: string) => ({ caseId: "c1", phase, sections: {}, parked: [], story: null });

function harness() {
  const body = { innerHTML: "" };
  const answers: Array<(v: unknown) => void> = [];
  const rejects: Array<(e: unknown) => void> = [];
  const api = loadDashboardModule<Api>(
    "dashboard-cockpit.js",
    ["dashboard-escape.js", "dashboard-time.js", "dashboard-fragments.js", "dashboard-cockpit-story.js"],
    {
      lastCockpit: null,
      lastCockpitRenderSignature: "",
      document: {
        getElementById: (id: string) =>
          id === "cockpitBody" ? body : id === "caseId" ? { value: "c1" } : null,
      },
      investigatorName: () => "",
      fetch: () =>
        new Promise((resolve, reject) => {
          answers.push(resolve);
          rejects.push(reject);
        }),
    },
  );
  return { api, body, answers, rejects };
}

const ok = (payload: unknown) => ({ ok: true, json: async () => payload });

describe("only the newest cockpit refresh paints (#3620)", () => {
  it("an older answer arriving after a newer one is dropped", async () => {
    const h = harness();
    const older = h.api.loadCockpit("c1");
    const newer = h.api.loadCockpit("c1");
    h.answers[1](ok(snap("containment")));
    await newer;
    const painted = h.body.innerHTML;
    h.answers[0](ok(snap("triage")));
    await older;
    expect(h.body.innerHTML).toBe(painted);
  });

  it("an older failure arriving after a newer answer does not replace it", async () => {
    const h = harness();
    const older = h.api.loadCockpit("c1");
    const newer = h.api.loadCockpit("c1");
    h.answers[1](ok(snap("containment")));
    await newer;
    const painted = h.body.innerHTML;
    h.rejects[0](new Error("boom"));
    await older;
    expect(h.body.innerHTML).toBe(painted);
    expect(h.body.innerHTML).not.toContain("could not load");
  });
});

describe("an abandoned newer refresh does not strand the cockpit (#3620 review)", () => {
  it("an older answer still paints while the newer refresh never settles", async () => {
    const h = harness();
    const older = h.api.loadCockpit("c1");
    void h.api.loadCockpit("c1"); // abandoned: its answer never comes
    h.answers[0](ok(snap("triage")));
    await older;
    expect(h.body.innerHTML).toContain("now-grid");
  });
});
