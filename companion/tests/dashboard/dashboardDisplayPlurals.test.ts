import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// The server writes "7 finding(s) reference this host" into the stored criterion. The panel shows a
// real plural; the stored text (which the AI prompt also reads) stays as it is.
const panel = loadDashboardModule<{ renderHostScope(ledger: unknown): string }>("dashboard-host-scope.js", [
  "dashboard-escape.js",
]);

const ledger = (detail: string) => ({
  hosts: [
    {
      name: "ACME-DC01",
      computedStatus: "suspected",
      effectiveStatus: "suspected",
      presence: "collected",
      events: 1,
      sources: [],
      eligibility: { eligible: false, criteria: [{ met: false, detail }] },
    },
  ],
  counts: {},
  gaps: [],
});

describe("host scope criteria use real plurals", () => {
  it.each([
    ["1 finding(s) reference this host", "1 finding references this host"],
    ["7 finding(s) reference this host", "7 findings reference this host"],
  ])("%s", (stored, shown) => {
    const html = panel.renderHostScope(ledger(stored));
    expect(html).toContain(shown);
    expect(html).not.toContain("(s)");
  });
});
