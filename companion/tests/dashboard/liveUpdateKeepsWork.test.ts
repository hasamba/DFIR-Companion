// A live update or a reconnect repaints panels the analyst is working in. It must not replace scope
// dates being edited, nor close a disclosure the analyst opened.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import type { ScopeApi } from "./dashboardApi.js";

interface Field {
  value: string;
  dataset: Record<string, string>;
}

function scopePage() {
  const field = (): Field => ({ value: "", dataset: {} });
  const els = { scopeStart: field(), scopeEnd: field() };
  const chip = { textContent: "", style: {}, classList: { toggle() {} } };
  const page: Record<string, object> = { ...els, scopeInfo: chip, applyScope: chip };
  const document = { getElementById: (id: string) => page[id] ?? null };
  const api = loadDashboardModule<ScopeApi>(
    "dashboard-scope.js",
    ["dashboard-state.js", "dashboard-time.js"],
    {
      document,
    },
  );
  const type = (el: Field, value: string) => {
    el.value = value;
    (api.DfirScope.refreshPending as (f: Field) => void)(el);
  };
  return { api, els, type };
}

const START = "2026-01-05T12:15:00.000Z";
const END = "2026-01-12T12:15:00.000Z";

describe("scope dates being edited and a window from the server", () => {
  it("keeps the edited date and updates the other one", () => {
    const p = scopePage();
    p.api.DfirScope.receive(START, END);
    p.type(p.els.scopeStart, "2026-01-09T00:15");
    p.api.DfirScope.receive(null, null);
    expect(p.els.scopeStart.value).toBe("2026-01-09T00:15");
    expect(p.els.scopeEnd.value).toBe("");
  });

  it("follows the server again once the edit is applied", () => {
    const p = scopePage();
    p.api.DfirScope.receive(START, END);
    p.type(p.els.scopeStart, "2026-01-09T00:15");
    p.api.DfirScope.confirm("2026-01-09T00:15:00.000Z", END);
    p.api.DfirScope.receive(START, END);
    expect(p.els.scopeStart.value).toBe("2026-01-05T12:15");
  });

  it("follows the server when the analyst typed the window's own date back", () => {
    const p = scopePage();
    p.api.DfirScope.receive(START, END);
    p.type(p.els.scopeStart, "2026-01-09T00:15");
    p.type(p.els.scopeStart, "2026-01-05T12:15");
    p.api.DfirScope.receive(null, null);
    expect(p.els.scopeStart.value).toBe("");
  });
});

describe("a repainted block keeps what the analyst opened", () => {
  // Just enough of an element: one <details> per <summary> in the markup, all closed when written.
  function box() {
    let parsed: { open: boolean; querySelector: () => { textContent: string } }[] = [];
    return {
      set innerHTML(html: string) {
        parsed = [...html.matchAll(/<summary>([^<]*)<\/summary>/g)].map((m) => ({
          open: false,
          querySelector: () => ({ textContent: m[1] }),
        }));
      },
      querySelectorAll: () => parsed,
    };
  }
  const { setHtmlKeepingOpen } = loadDashboardModule<{ setHtmlKeepingOpen(el: object, html: string): void }>(
    "dashboard-values.js",
    [],
  );
  const markup = (...titles: string[]) =>
    titles.map((t) => `<details><summary>${t}</summary>x</details>`).join("");

  it("reopens by title, and leaves the others closed", () => {
    const el = box();
    setHtmlKeepingOpen(el, markup("changes", "how it was imported"));
    el.querySelectorAll()[1].open = true;
    setHtmlKeepingOpen(el, markup("warnings", "changes", "how it was imported"));
    expect(el.querySelectorAll().map((d) => d.open)).toEqual([false, false, true]);
  });
});
