// The scope chip says when the two date fields hold a window that is not applied yet.
//
// In Chrome, while the date-and-time calendar is still open, the first click on Apply only closes
// the calendar and never reaches the button. The fields then show the new dates while the case is
// still filtered by the old window, and nothing said so. The chip now does, and Apply is marked.
import { describe, expect, it } from "vitest";
import type { ScopeApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type El = { value: string; textContent: string; style: { color: string }; classList: Set<string> };

function page() {
  const mk = (): El => ({ value: "", textContent: "", style: { color: "" }, classList: new Set() });
  const els: Record<string, El> = {
    scopeStart: mk(),
    scopeEnd: mk(),
    scopeInfo: mk(),
    applyScope: mk(),
  };
  for (const el of Object.values(els)) {
    const s = el.classList;
    (el as unknown as { classList: unknown }).classList = {
      add: (c: string) => s.add(c),
      remove: (c: string) => s.delete(c),
      toggle: (c: string, on: boolean) => (on ? s.add(c) : s.delete(c)),
      contains: (c: string) => s.has(c),
    };
  }
  const document = { getElementById: (id: string) => els[id] ?? null };
  const api = loadDashboardModule<ScopeApi>(
    "dashboard-scope.js",
    ["dashboard-state.js", "dashboard-time.js"],
    {
      document,
    },
  );
  const pending = () =>
    (els.applyScope.classList as unknown as { contains(c: string): boolean }).contains("scope-pending");
  return { api, els, pending };
}

const START = "2026-01-05T12:15:00.000Z";
const END = "2026-01-12T12:15:00.000Z";

describe("unapplied scope edits are visible", () => {
  it("a window received from the server is not pending", () => {
    const t = page();
    t.api.DfirScope.receive(START, END);
    expect(t.pending()).toBe(false);
    expect(t.els.scopeInfo.textContent).not.toContain("not applied");
  });

  it("a changed date field marks Apply and the chip until it is applied", () => {
    const t = page();
    t.api.DfirScope.receive(START, END);
    t.els.scopeStart.value = "2026-01-09T00:15";
    t.api.DfirScope.refreshPending();
    expect(t.pending()).toBe(true);
    expect(t.els.scopeInfo.textContent).toContain("not applied");

    t.api.DfirScope.confirm("2026-01-09T00:15:00.000Z", END);
    expect(t.pending()).toBe(false);
    expect(t.els.scopeInfo.textContent).not.toContain("not applied");
  });

  it("changing a field back to the active window clears the mark", () => {
    const t = page();
    t.api.DfirScope.receive(START, END);
    t.els.scopeEnd.value = "2026-01-13T00:00";
    t.api.DfirScope.refreshPending();
    t.els.scopeEnd.value = "2026-01-12T12:15";
    t.api.DfirScope.refreshPending();
    expect(t.pending()).toBe(false);
  });

  it("seconds in the saved window do not count as a change (the fields hold minutes)", () => {
    const t = page();
    t.api.DfirScope.receive("2026-01-05T12:15:42.123Z", null);
    t.api.DfirScope.refreshPending();
    expect(t.pending()).toBe(false);
  });

  it("leaves the could-not-load chip and its Retry in place", () => {
    const t = page();
    const chip = t.els.scopeInfo as unknown as { children: unknown[]; textContent: string };
    chip.children = [{}, {}];
    chip.textContent = "could not load the time window";
    t.els.scopeStart.value = "2026-01-09T00:15";
    t.api.DfirScope.refreshPending();
    expect(chip.textContent).toBe("could not load the time window");
  });

  it("an emptied field with no window set is not pending", () => {
    const t = page();
    t.api.DfirScope.receive(null, null);
    t.api.DfirScope.refreshPending();
    expect(t.pending()).toBe(false);
    expect(t.els.scopeInfo.textContent).toBe("none (all events)");
  });
});
