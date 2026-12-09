import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// The Dashboard view menu's report shortcut says where its template comes from.
//
// THE BUG THIS PINS. The entry read "↳ Generate Standard report" — nothing tied "Standard" to the
// view the analyst was on, so it looked like a stray item in a layout menu. Clicking it also
// replaces the case's saved report template, which the label never mentioned. The Threat Hunt view
// was missing from the name map, so its entry read "Generate matching report".

interface Api {
  initViewPresets(): void;
}

interface View {
  id: string;
  name: string;
  reportTemplateId?: string;
}

/** Open the view menu with `view` active and return the HTML it draws. */
function menuHtml(view: View | null): string {
  const handlers: Record<string, (e: { stopPropagation(): void }) => void> = {};
  const menu = {
    style: { display: "none" },
    innerHTML: "",
    classList: { add: () => {}, remove: () => {} },
    addEventListener: () => {},
    querySelectorAll: () => [],
    getBoundingClientRect: () => ({ left: 100, right: 300 }),
    contains: () => false,
  };
  const btn = {
    addEventListener: (type: string, fn: (e: { stopPropagation(): void }) => void) => {
      handlers[type] = fn;
    },
    setAttribute: () => {},
    contains: () => false,
  };
  const api = loadDashboardModule<Api>("dashboard-view-presets.js", ["dashboard-escape.js"], {
    document: {
      getElementById: (id: string) =>
        id === "dashViewMenu" ? menu : id === "dashViewBtn" ? btn : { value: "" },
      addEventListener: () => {},
    },
    localStorage: { getItem: () => null, setItem: () => {} },
    fetch: () => new Promise(() => {}),
    DASHBOARD_VIEWS: view ? [view] : [],
    SECTION_DEFS: [],
    DfirState: { activeView: () => view, lastState: () => null, setActiveView: () => {} },
  });
  api.initViewPresets();
  handlers.click({ stopPropagation: () => {} });
  return menu.innerHTML;
}

describe("view menu report shortcut label", () => {
  it("names the view and the template instead of 'Generate Standard report'", () => {
    const html = menuHtml({ id: "now", name: "Now", reportTemplateId: "standard" });
    expect(html).toContain("↳ Report for this view <small>(Standard template)</small>");
    expect(html).not.toContain("Generate Standard report");
  });

  it("warns on hover that it sets the case's report template and that PDF/Word live in Export", () => {
    const html = menuHtml({ id: "now", name: "Now", reportTemplateId: "standard" });
    expect(html).toMatch(/title="[^"]*sets it as this case&#39;s report template[^"]*Export menu\."/);
  });

  it("names the Threat Hunt template rather than 'matching report'", () => {
    const html = menuHtml({ id: "hunt", name: "Threat Hunt", reportTemplateId: "threat-hunt-summary" });
    expect(html).toContain("(Threat Hunt Summary template)");
    expect(html).not.toContain("matching report");
  });

  it("drops the template name for a custom template id", () => {
    const html = menuHtml({ id: "mine", name: "Mine", reportTemplateId: "my-own" });
    expect(html).toContain("↳ Report for this view</button>");
    expect(html).toContain("its paired template");
  });

  it("shows no shortcut when the view has no paired template, or on Custom", () => {
    expect(menuHtml({ id: "x", name: "X" })).not.toContain('data-action="report"');
    expect(menuHtml(null)).not.toContain('data-action="report"');
  });
});
