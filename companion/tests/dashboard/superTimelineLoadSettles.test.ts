// The Super-timeline on a big case (#3450): a request takes seconds, and the dashboard asks again on
// live updates. Every newer request used to discard the answer to the one before, so with answers
// slower than the updates nothing was ever drawn — "Loading super-timeline…" above, "—" in the list.
// An answer to the question still being asked (same case, same filters) is drawn now even when a
// newer identical request is on its way; an older answer never overwrites a newer one; and the list
// itself says it is loading until the first answer arrives.
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  loadSuperTimeline: (caseId?: string) => void;
}

const PRELOAD = [
  "dashboard-state.js",
  "dashboard-escape.js",
  "dashboard-time.js",
  "dashboard-timeline-view.js",
  "dashboard-selection.js",
];

// Rows need the page's inline icon helpers, so an answer is told apart by its total (the pager line).
const page = (total: number) => ({ events: [], total, origins: [], hosts: [], labelsAvailable: [] });

function dropdown(prefix: string): Record<string, Record<string, unknown>> {
  return {
    [`${prefix}Wrap`]: { style: { display: "" } },
    [`${prefix}Btn`]: { textContent: "", classList: { toggle: () => {} } },
    [`${prefix}Menu`]: { innerHTML: "", hidden: true },
  };
}

function harness() {
  const elements: Record<string, Record<string, unknown>> = {
    caseId: { value: "INC-1" },
    superTimelineMsg: { textContent: "", style: { color: "" } },
    superTimelineList: { innerHTML: "—" },
    stPager: { textContent: "" },
    stFrom: { value: "" },
    stTo: { value: "" },
    ...dropdown("stOrigin"),
    ...dropdown("stHost"),
  };
  const pending: { url: string; resolve: (body: unknown) => void; reject: (e: unknown) => void }[] = [];
  const api = loadDashboardModule<Api>("dashboard-super-timeline.js", PRELOAD, {
    URLSearchParams,
    document: {
      getElementById: (id: string) => elements[id] ?? null,
      addEventListener: () => {},
      querySelectorAll: () => [],
    },
    fetch: (url: string) =>
      new Promise((resolve, reject) =>
        pending.push({
          url,
          resolve: (body) => resolve({ ok: true, status: 200, json: () => Promise.resolve(body) }),
          reject,
        }),
      ),
  });
  const list = () => String(elements.superTimelineList.innerHTML);
  const msg = () => String(elements.superTimelineMsg.textContent);
  const shown = () => String(elements.stPager.textContent);
  return { api, pending, list, msg, shown, elements };
}
const drain = () => new Promise((r) => setImmediate(r));

describe("Super-timeline load on a slow, busy case (#3450)", () => {
  it("the list says it is loading until the first answer arrives", async () => {
    const h = harness();
    h.api.loadSuperTimeline();
    expect(h.list()).toContain("Loading super-timeline…");
    expect(h.list()).not.toBe("—");
    h.pending[0].resolve(page(3));
    await drain();
    expect(h.shown()).toBe("1–0 of 3");
    expect(h.list()).not.toContain("Loading");
    expect(h.msg()).toBe("");
  });

  it("draws an answer to the same question even when a newer identical request is on its way", async () => {
    const h = harness();
    h.api.loadSuperTimeline();
    h.api.loadSuperTimeline(); // a live update asks again before the first answer
    h.pending[0].resolve(page(5));
    await drain();
    expect(h.shown()).toBe("1–0 of 5");
    h.pending[1].resolve(page(7));
    await drain();
    expect(h.shown()).toBe("1–0 of 7");
    expect(h.msg()).toBe("");
  });

  it("never lets an older answer overwrite a newer one already drawn", async () => {
    const h = harness();
    h.api.loadSuperTimeline();
    h.api.loadSuperTimeline();
    h.pending[1].resolve(page(7));
    await drain();
    h.pending[0].resolve(page(5));
    await drain();
    expect(h.shown()).toBe("1–0 of 7");
  });

  it("does not draw an earlier answer once the filters changed", async () => {
    const h = harness();
    h.api.loadSuperTimeline();
    h.elements.stFrom.value = "2026-01-02T00:00";
    h.api.loadSuperTimeline();
    h.pending[0].resolve(page(5));
    await drain();
    expect(h.shown()).toBe("");
  });

  it("does not draw one case's answer into another case", async () => {
    const h = harness();
    h.api.loadSuperTimeline();
    h.elements.caseId.value = "INC-2";
    h.api.loadSuperTimeline();
    h.pending[0].resolve(page(5));
    await drain();
    expect(h.shown()).toBe("");
  });

  it("does not draw an answer from an earlier visit after the analyst comes back to the case", async () => {
    const h = harness();
    h.api.loadSuperTimeline(); // visit 1 of INC-1
    h.elements.caseId.value = "INC-2";
    h.api.loadSuperTimeline();
    h.elements.caseId.value = "INC-1";
    h.api.loadSuperTimeline(); // visit 2 of INC-1, same filters
    h.pending[0].resolve(page(5));
    await drain();
    expect(h.shown()).toBe("");
    h.pending[2].resolve(page(7));
    await drain();
    expect(h.shown()).toBe("1–0 of 7");
  });
});
