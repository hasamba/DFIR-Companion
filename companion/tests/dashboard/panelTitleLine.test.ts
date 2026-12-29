import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// A panel's title line holds its name and, at most, the "?" tooltip. Counts, filters, buttons and short
// notes go on the .panel-bar line below it, so collapsed panels all look the same.
const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
const titles = [...html.matchAll(/<section[^>]*id="(sec-[a-z0-9-]+)"[^>]*>\s*<h2>([\s\S]*?)<\/h2>/g)].map(
  (m) => [m[1], m[2]] as const,
);

describe("panel title lines", () => {
  it("finds the panels", () => {
    expect(titles.length).toBeGreaterThan(60);
  });

  it.each(titles)("%s has only a name and an optional ?", (_id, inner) => {
    const name = inner
      .replace(/<button type="button" class="q-tip"[^>]*><\/button>$/, "")
      .replace(/^<span id="veloHuntsTitle">([^<]*)<\/span>$/, "$1");
    expect(name).not.toContain("<");
    expect(name.trim()).not.toBe("");
  });
});
