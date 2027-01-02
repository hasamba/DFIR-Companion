// An answer that arrives after the analyst opened another case is not drawn.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  doMemNextSteps: () => void;
  DfirCaseGone: (caseId: string) => boolean;
}

const settle = () => new Promise((done) => setImmediate(done));

function setup(preload: string[]) {
  const elements: Record<string, Record<string, unknown>> = {};
  const get = (id: string) =>
    (elements[id] ??= { value: "", textContent: "", innerHTML: "", disabled: false });
  get("caseId").value = "case-1";
  let reply: () => void = () => {};
  const api = loadDashboardModule<Api>("dashboard-memory-next-steps.js", preload, {
    document: { getElementById: get, querySelector: () => null, addEventListener: () => {} },
    fetch: () =>
      new Promise((resolve) => {
        reply = () => resolve({ ok: false, status: 500, json: async () => ({ error: "invented failure" }) });
      }),
    esc: (s: unknown) => String(s),
  });
  return { api, get, reply: () => reply() };
}

describe("a late answer after a case switch", () => {
  it.each([
    ["case-1", "invented failure"],
    ["case-2", ""],
  ])("asked for case-1, answered with %s on screen", async (onScreen, drawn) => {
    const { api, get, reply } = setup(["dashboard-case-gone.js"]);
    api.doMemNextSteps();
    get("caseId").value = onScreen;
    reply();
    await settle();
    await settle();
    const painted = String(get("memNextSteps").innerHTML);
    if (drawn) expect(painted).toContain(drawn);
    else expect(painted).toBe("");
  });

  it("says whether the case asked about has been left", () => {
    const { api } = setup(["dashboard-case-gone.js"]);
    expect(api.DfirCaseGone("case-1")).toBe(false);
    expect(api.DfirCaseGone("case-9")).toBe(true);
  });
});
