// The cockpit header ("8 new · last reviewed 2h ago · <investigator>" and the phase) is written only
// when a snapshot paints. A switch must take it off at once: the next case's read waits for a free
// lane, and until it lands the last case's counts stood over the new case.
import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const DEPS = [
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-fragments.js",
  "dashboard-cockpit-story.js",
];
const snapshot = {
  caseId: "CASE-A",
  phase: "containment",
  newSinceReview: 8,
  investigator: "alice",
  sections: {},
  parked: [],
  story: null,
};

async function painted() {
  const p = fakePage();
  const api = loadDashboardModule<{ initCockpit(): void; loadCockpit(id: string): Promise<void> }>(
    "dashboard-cockpit.js",
    DEPS,
    { ...p.globals, lastCockpit: null, lastCockpitRenderSignature: "", investigatorName: () => "" },
  );
  api.initCockpit();
  const load = api.loadCockpit("CASE-A");
  p.requests[0].answer(snapshot);
  await load;
  await drainAll();
  expect(p.el("cockpitReviewMeta").textContent).toContain("8 new");
  return { p, api };
}

describe("cockpit header and a case switch", () => {
  it("takes the last case's header and cards off when another case opens", async () => {
    const { p, api } = await painted();
    p.open("CASE-B", api);
    expect(p.el("cockpitReviewMeta").textContent).toBe("");
    expect(p.el("cockpitPhase").textContent).toBe("");
    expect(p.el("cockpitBody").innerHTML).toContain("Loading");
  });

  it("takes them off when the case load is stopped", async () => {
    const { p, api } = await painted();
    p.cancel(api);
    expect(p.el("cockpitReviewMeta").textContent).toBe("");
    expect(p.el("cockpitBody").innerHTML).not.toContain("containment");
  });

  it("keeps them when the same case is opened again", async () => {
    const { p, api } = await painted();
    p.open("CASE-A", api);
    expect(p.el("cockpitReviewMeta").textContent).toContain("8 new");
  });
});
