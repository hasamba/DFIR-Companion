import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { test, expect } from "../fixtures/test.js";
import { waitForCaseRendered } from "../fixtures/sections.js";
import { expectLedger, guardEgress, openCase, overlayIds, setOverlay, settle } from "./harness.js";

// Covers: NO USER STORY EXISTS.
// axe over every section (the Analyst view shows them all) and every dialog, in both themes, including
// WCAG 2.2 target size. a11y/axe.spec.ts counts three dialogs in one theme; this names the element,
// and an entry that no longer happens fails.

const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function scan(page: Page, theme: string, found: Map<string, string>, within?: string): Promise<void> {
  let builder = new AxeBuilder({ page }).withTags(TAGS);
  if (within) builder = builder.include(`#${within}`);
  for (const violation of (await builder.analyze()).violations) {
    for (const node of violation.nodes) {
      // Positions and counts differ between runs; the element's shape does not.
      const target = node.target
        .join(" ")
        .replace(/:nth-child\(\d+\)/g, "")
        .replace(/\\?[0-9a-f]{8,}|\d+/g, "N");
      const key = `${theme} ${within ? "dialog" : "page"} ${violation.id} ${target}`;
      if (!found.has(key)) found.set(key, node.failureSummary?.split("\n")[1]?.trim() ?? violation.help);
    }
  }
}

for (const theme of ["light", "dark"]) {
  for (const scope of ["page", "dialog"]) {
    test(`axe: ${scope === "page" ? "every section" : "every dialog"}, ${theme}`, async ({
      page,
      context,
      demoCase,
    }) => {
      test.setTimeout(300_000);
      await guardEgress(context);
      // Dialogs are scanned over the default view: axe's time grows with what is shown behind them.
      if (scope === "page") await openCase(page, demoCase);
      else {
        await page.goto(`/dashboard?caseId=${encodeURIComponent(demoCase)}`);
        await waitForCaseRendered(page, demoCase);
        await settle(page);
      }
      // Colours fade between themes; a scan mid-fade reads a colour nobody sees.
      await page.emulateMedia({ reducedMotion: "reduce" });
      await page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);
      await page.waitForTimeout(1_000);
      const found = new Map<string, string>();
      if (scope === "page") {
        await expect(page.locator("article[data-cockpit-id]").first()).toBeAttached({ timeout: 30_000 });
        await scan(page, theme, found);
      } else {
        for (const id of await overlayIds(page)) {
          await setOverlay(page, id, true);
          await scan(page, theme, found, id);
          await setOverlay(page, id, false);
        }
      }
      expectLedger("axe", found, (k) => k.startsWith(`${theme} ${scope} `));
    });
  }
}
