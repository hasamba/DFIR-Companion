// Contrast guard for the raw-evidence banners (`.raw-banner`).
//
// Four notices share the class: the raw-file prompt ("Raw evidence not directly supported" and
// "run a tool on it?"), the drop-folder status, held hunt results and encrypted drops. The box had
// a hard-coded dark background (#241a08) while its text took the theme's --text-bright, so in the
// light theme the heading rendered near-black on near-black (~1.1:1). The background must come
// from the theme, and every text role the banner paints must clear 4.5:1 on it.
//
// Regression: ISSUE-001 — raw-evidence banner heading unreadable in the light theme
// Found by /qa on 2026-12-07
// Report: .gstack/qa-reports/run-20261207T205340Z/qa-report-dashboard-2026-12-07.md
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { contrastHex } from "../../scripts/theme/contrast.js";
import { readDashboardCss } from "../../scripts/theme/loadBaseline.js";

const css = readFileSync(new URL("../../../public/css/dashboard-timeline.css", import.meta.url), "utf8");

/** Declarations of the first rule whose selector is exactly `selector`. */
function ruleBody(selector: string): string {
  const m = new RegExp(`(^|\\n)${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`).exec(
    css,
  );
  expect(m, `no rule for ${selector}`).not.toBeNull();
  return (m as RegExpExecArray)[2];
}

const dashboard = readDashboardCss();

/** One built-in theme's hex tokens. */
function themeTokens(name: string): Record<string, string> {
  const at = dashboard.indexOf(`:root[data-theme="${name}"] {`);
  expect(at, `no block for theme ${name}`).toBeGreaterThan(-1);
  const body = dashboard.slice(at, dashboard.indexOf("\n}", at));
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/^\s*(--[-\w]+)\s*:\s*(#[0-9a-fA-F]{6})\s*;/gm)) out[m[1]] = m[2];
  return out;
}

const BUILT_IN = ["dark", "light"];

describe("raw-evidence banner: contrast (ISSUE-001)", () => {
  it("takes its background from the theme, not a hard-coded colour", () => {
    const body = ruleBody(".raw-banner");
    expect(body).toMatch(/background:\s*var\(--warning-bg\)/);
    expect(body).not.toMatch(/background:\s*#/);
  });

  // The roles the banner renders: heading and body (--text-bright), the file list and the
  // Dismiss / "No" button (--text-muted).
  it.each(BUILT_IN)("%s: banner text meets 4.5:1 on its background", (theme) => {
    const t = themeTokens(theme);
    expect(contrastHex(t["--text-bright"], t["--warning-bg"])).toBeGreaterThanOrEqual(4.5);
    expect(contrastHex(t["--text-muted"], t["--warning-bg"])).toBeGreaterThanOrEqual(4.5);
  });
});
