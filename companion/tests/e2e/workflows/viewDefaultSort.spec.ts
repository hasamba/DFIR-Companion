import { test, expect } from "../fixtures/test.js";
import type { Page } from "@playwright/test";

// Covers: US-153
// (feature-user-stories.csv) — a dashboard view's declared starting sort (#3811). Triage says
// "Sorted by severity" in its description and in the manual; picking it must actually put the
// most severe events first. The sort arrows still win afterwards, and restoring the saved view on
// a reload must not overwrite a sort the analyst set by hand.

const SEV = ["Critical", "High", "Medium", "Low", "Info"];

async function openDashboard(page: Page, caseId: string): Promise<void> {
  await page.goto(`/dashboard?caseId=${encodeURIComponent(caseId)}`);
  await page.waitForLoadState("networkidle");
  await expect(page.locator("#sec-timeline .ev-row").first()).toBeAttached({ timeout: 30_000 });
}

async function pickView(page: Page, id: string): Promise<void> {
  await page.locator("#dashViewBtn").click();
  const menu = page.locator("#dashViewMenu");
  await expect(menu).toBeVisible();
  await menu.locator(`.dv-item[data-view="${id}"]`).click();
  await expect(page.locator("#sec-timeline")).toBeVisible();
}

/** Severity rank of every rendered timeline row, top to bottom (0 = Critical). */
async function rowRanks(page: Page): Promise<number[]> {
  const classes = await page
    .locator("#sec-timeline .ev-row")
    .evaluateAll((rows) => rows.map((r) => r.className));
  return classes.map((c) => {
    const m = /\bsevr-(\w+)/.exec(c);
    const i = m ? SEV.indexOf(m[1]) : -1;
    return i === -1 ? SEV.length : i;
  });
}

const isSeverityFirst = (ranks: number[]): boolean => ranks.every((r, i) => i === 0 || ranks[i - 1] <= r);

function activeArrow(page: Page, key: string, dir: string) {
  return page.locator(`#sec-timeline .tl-arrow.active[data-sortkey="${key}"][data-sortdir="${dir}"]`);
}

test("US-153: picking Triage sorts the timeline by severity; the arrows and a reload keep the analyst's choice", async ({
  page,
  demoCase,
}) => {
  // Five view picks and a reload: comfortably past the 30s default on a loaded machine.
  test.setTimeout(120_000);
  await openDashboard(page, demoCase);

  // Analyst declares a chronological start, and the seeded case mixes severities, so time order
  // is not also severity order.
  await pickView(page, "analyst");
  await expect(activeArrow(page, "date", "asc")).toBeVisible();
  expect(isSeverityFirst(await rowRanks(page)), "the seeded case must mix severities").toBe(false);

  await pickView(page, "triage");
  await expect(activeArrow(page, "severity", "desc")).toBeVisible();
  await expect.poll(async () => isSeverityFirst(await rowRanks(page))).toBe(true);
  const ranks = await rowRanks(page);
  expect(ranks[0], "the most severe event leads").toBe(Math.min(...ranks));

  // The arrows still win after the view, and a reload restores the view without resetting them.
  await page.locator('#sec-timeline .tl-arrow[data-sortkey="date"][data-sortdir="asc"]').click();
  await expect(activeArrow(page, "date", "asc")).toBeVisible();
  await page.reload();
  await page.waitForLoadState("networkidle");
  await expect(page.locator("#sec-timeline")).toBeVisible();
  await expect(activeArrow(page, "date", "asc")).toBeVisible();
  expect(isSeverityFirst(await rowRanks(page))).toBe(false);

  // Picking a chronological view after a severity one puts it back in time order.
  await pickView(page, "triage");
  await expect(activeArrow(page, "severity", "desc")).toBeVisible();
  await pickView(page, "analyst");
  await expect(activeArrow(page, "date", "asc")).toBeVisible();
  await expect.poll(async () => isSeverityFirst(await rowRanks(page))).toBe(false);
});
