import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// public/js/dashboard-velo-manual.js — a bundle card's "Copy as VQL", for a companion that cannot
// reach the Velociraptor server.

interface VeloManualApi {
  veloManualBlockedReason(caseId: string): string;
  veloManualHuntHtml(bundle: Record<string, unknown>): string;
  veloManualCollectorHtml(opts: Record<string, unknown>): string;
  veloManualAnswerHtml(j: Record<string, unknown>): string;
}

const man = loadDashboardModule<VeloManualApi>(
  "dashboard-velo-manual.js",
  [
    "dashboard-escape.js",
    "dashboard-values.js",
    "dashboard-velo-case.js",
    "dashboard-velo-os.js",
    "dashboard-velo-collect.js",
    "dashboard-velo-collector.js",
  ],
  { document: { querySelector: () => null } },
);

describe("dashboard-velo-manual.js", () => {
  it("needs a case but no Velociraptor server", () => {
    expect(man.veloManualBlockedReason("")).toMatch(/Connect to a case first/);
    expect(man.veloManualBlockedReason("c1")).toBe("");
  });

  it("the hunt form starts at the bundle's expiry and offers free-text labels", () => {
    const html = man.veloManualHuntHtml({ expirySeconds: 86400, os: "windows" });
    expect(html).toMatch(/value="86400" selected/);
    expect(html).toContain("velo-man-inc");
    expect(html).toContain("velo-man-exc");
  });

  it("the collector form forces Generic on macOS and needs a bundle OS", () => {
    const mac = man.veloManualCollectorHtml({
      os: "macos",
      osLabel: "macOS",
      encryption: "auto",
      arches: [{ arch: "arm64", label: "Apple Silicon" }],
    });
    expect(mac).toMatch(/velo-man-generic" checked disabled/);
    const win = man.veloManualCollectorHtml({
      os: "windows",
      osLabel: "Windows",
      encryption: "none",
      arches: [{ arch: "amd64", label: "64-bit (x64)" }],
    });
    expect(win).not.toMatch(/checked disabled/);
    expect(man.veloManualCollectorHtml({ arches: [] })).toMatch(/Set this bundle's OS/);
  });

  it("escapes every server string in the answer and never puts the program or password in markup", () => {
    const html = man.veloManualAnswerHtml({
      vql: "SELECT '<b>' FROM scope()",
      steps: ["<img src=x>"],
      notes: ["a & b"],
      password: "pw-secret",
    });
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
    expect(html).toContain("a &amp; b");
    expect(html).not.toContain("pw-secret");
    expect(html).not.toContain("SELECT");
    expect(html).toContain("velo-man-secret");
  });
});
