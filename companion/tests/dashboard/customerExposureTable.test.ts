import { describe, expect, it } from "vitest";
import { drainAll, fakePage } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// Customer Exposure results are a table built from provider answers, which are untrusted text.
const HOSTILE = `"><img src=x onerror=alert(1)>`;

async function render(findings: Record<string, unknown>[]): Promise<string> {
  const p = fakePage("CASE-A");
  const api = loadDashboardModule<{ loadCustomerExposure(caseId: string): void }>(
    "dashboard-exposure-fp.js",
    ["dashboard-escape.js", "dashboard-time.js", "dashboard-load-error.js"],
    { ...p.globals, DfirPanelDefer: { ...(p.globals.DfirPanelDefer as object), skip: () => false } },
  );
  api.loadCustomerExposure("CASE-A");
  p.requests
    .find((r) => r.url.includes("customer-exposure"))!
    .answer({
      targets: { domains: [], emails: [] },
      providers: ["HIBP"],
      exposure: { results: findings, errors: [] },
    });
  await drainAll();
  return p.el("customerExposure").innerHTML;
}

describe("customer exposure table", () => {
  it("escapes every field a provider controls", async () => {
    const html = await render([
      {
        provider: HOSTILE,
        targetType: HOSTILE,
        target: HOSTILE,
        email: `${HOSTILE}2`,
        breach: HOSTILE,
        breachDate: HOSTILE,
        sourceUrl: `https://acme.example/${HOSTILE}`,
        exposedData: [HOSTILE],
      },
    ]);
    expect(html).toContain("<table");
    expect(html).toContain("&lt;img");
    expect(html).not.toContain("<img");
  });

  it("prints the address once when target and result are the same, and both when they differ", async () => {
    const row = { provider: "HIBP", breach: "Example", targetType: "email", target: "alice@acme.example" };
    const count = (html: string) => html.split("alice@acme.example").length - 1;
    expect(count(await render([{ ...row, email: "alice@acme.example" }]))).toBe(1);
    const other = await render([
      {
        provider: "HIBP",
        breach: "Example",
        targetType: "domain",
        target: "acme.example",
        email: "alice@acme.example",
      },
    ]);
    expect(count(other)).toBe(1);
    expect(other).toContain("domain: acme.example");
  });
});
