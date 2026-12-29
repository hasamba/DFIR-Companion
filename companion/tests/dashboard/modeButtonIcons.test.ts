import { describe, expect, it } from "vitest";
import { readDashboardCss } from "../../scripts/theme/loadBaseline.js";

// Found by /qa on 2026-12-29. The Enrich / Anon / AI buttons change colour when they are on. Their icons
// were pictures with a fixed stroke colour, so in the light theme an active button showed a dark icon on
// dark teal. A mask painted with currentColor follows the button's text colour in every state and theme.
const css = readDashboardCss();
const bodies = (id: string) =>
  [...css.matchAll(/([^{}]*)\{((?:[^{}"]|"[^"]*")*)\}/g)]
    .filter((m) => m[1].includes(`#${id}::before`))
    .map((m) => m[2]);

describe("mode button icons follow the button colour", () => {
  it.each(["enrichToggle", "anonToggle", "aiToggle"])("%s", (id) => {
    const rules = bodies(id);
    expect(rules.some((b) => /background:\s*currentColor/.test(b) && /[^-]mask:\s*url\(/.test(b))).toBe(true);
    expect(rules.filter((b) => b.includes("background-image"))).toEqual([]);
  });
});
