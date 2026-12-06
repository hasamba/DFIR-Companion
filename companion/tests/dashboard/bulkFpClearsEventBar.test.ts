import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3346 — after a bulk Mark False Positive the selection was emptied, but the events banner
// ("50 events selected") stayed up: the modal's onDone cleared the selection without redrawing it.

interface BulkSelectApi {
  updateBulkBar(): void;
  bulkMarkFalsePositive(): void;
}

function fakeElement() {
  const classes = new Set<string>();
  return {
    classes,
    value: "",
    textContent: "",
    classList: {
      add: (c: string) => void classes.add(c),
      remove: (c: string) => void classes.delete(c),
    },
  };
}

function harness() {
  const els: Record<string, ReturnType<typeof fakeElement>> = {};
  const el = (id: string) => (els[id] ??= fakeElement());
  el("caseId").value = "c1";
  const selected = new Set<string>();
  let onDone: (() => void) | undefined;
  const api = loadDashboardModule<BulkSelectApi>("dashboard-bulk-select.js", [], {
    document: { getElementById: el },
    DfirSelection: {
      events: {
        ids: () => [...selected],
        count: () => selected.size,
        clear: () => selected.clear(),
      },
    },
    DfirState: { lastFt: () => [], lastState: () => null },
    renderTimelineEvents: () => {},
    swSelToolbar: () => {},
    swRenderCanvas: () => {},
    openFalsePositiveModal: (
      _kind: string,
      _ref: string,
      _label: string,
      _extra: unknown[],
      done: () => void,
    ) => {
      onDone = done;
    },
  });
  return { api, el, selected, runOnDone: () => onDone?.() };
}

describe("bulk Mark False Positive clears the events selection banner (#3346)", () => {
  it("hides the banner once the marked events are deselected", () => {
    const { api, el, selected, runOnDone } = harness();
    selected.add("e1");
    selected.add("e2");
    api.updateBulkBar();
    expect(el("evBulkBar").classes.has("active")).toBe(true);
    expect(el("evBulkCount").textContent).toBe("2 events selected");

    api.bulkMarkFalsePositive();
    runOnDone();

    expect(selected.size).toBe(0);
    expect(el("evBulkBar").classes.has("active")).toBe(false);
  });
});
