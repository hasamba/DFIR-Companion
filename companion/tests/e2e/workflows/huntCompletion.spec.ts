import { test, expect } from "../fixtures/test.js";
import { revealSections, waitForCaseRendered } from "../fixtures/sections.js";

// Covers: US-465
// (feature-user-stories.csv) — the Hunt Workbench query box. A suggestion chip clicked before the
// analyst has placed the caret (it sits at 0 on the default query) must not glue the field onto
// the query: "user.nameseverity>=High" failed validation as "Unknown field" (#3810).

test("US-465: a field chip clicked without focusing the query box does not glue onto the query", async ({
  page,
  demoCase,
}) => {
  await page.goto(`/dashboard?caseId=${encodeURIComponent(demoCase)}`);
  await waitForCaseRendered(page, demoCase);
  await revealSections(page, "sec-hunt-workbench");

  const query = page.locator("#hqQuery");
  await expect(query).toHaveValue(/^severity>=High/);
  const chip = page.locator('#hqSuggestions [data-hq-complete="user.name"]');
  await expect(chip).toBeVisible({ timeout: 30_000 });
  await chip.click();

  await expect(query).toHaveValue(/^user\.name severity>=High/);
  await expect(page.locator("#hqStatus")).not.toContainText("user.nameseverity");
});
