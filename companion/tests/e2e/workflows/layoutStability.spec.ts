import { test, expect } from "../fixtures/test.js";
import type { Page } from "@playwright/test";

// Covers: US-006, US-227
// (feature-user-stories.csv) — the dashboard opening a case without moving the page under the
// analyst's pointer: the disk-space banner appearing after its own fetch, and a toolbar badge
// appearing after load (#3812).
//
// Asserts positions, not a CLS number. A cumulative-layout-shift threshold is noisy on shared CI
// hardware (the report saw 0.10 to 0.99 for the same page), so each test pins the one element a
// shift would move and checks that it did not move.

const WARNING_DISK = {
  level: "warning",
  totalBytes: 100e9,
  freeBytes: 12e9,
  usedPct: 88,
  perCase: [],
};

async function openSettledCase(page: Page, caseId: string): Promise<void> {
  await page.goto(`/dashboard?caseId=${encodeURIComponent(caseId)}`);
  await expect(page.locator("#caseId")).toHaveValue(caseId);
  await expect(page.locator("#caseLoadingOverlay")).toBeHidden({ timeout: 60_000 });
}

/** Two animation frames: the toolbar refit runs in the frame after its observer fires. */
async function afterTwoFrames(page: Page): Promise<void> {
  await page.evaluate(
    () => new Promise<void>((r) => requestAnimationFrame(() => requestAnimationFrame(() => r()))),
  );
}

test("the disk-space banner appears without pushing the case content down", async ({ page, demoCase }) => {
  test.setTimeout(120_000);
  // Hold the /disk-stats answer until the page has settled, so the banner's arrival is the only
  // change between the two measurements of <main>.
  let release: () => void = () => {};
  const released = new Promise<void>((r) => (release = r));
  await page.route("**/disk-stats", async (route) => {
    await released;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(WARNING_DISK),
    });
  });
  await openSettledCase(page, demoCase);
  await afterTwoFrames(page);

  const banner = page.locator("#diskWarnBanner");
  await expect(banner).toBeHidden();
  // The gap between the header and <main>, not <main>'s own top: the header's height can change
  // for unrelated reasons while the page settles (toolbar badges), and that is the next test.
  const mainTop = (): Promise<number> =>
    page.evaluate(
      () =>
        document.getElementById("main")!.getBoundingClientRect().top -
        document.querySelector("header")!.getBoundingClientRect().bottom,
    );
  const before = await mainTop();

  release();
  await expect(banner, "a warning-level report must still raise the banner").toBeVisible({
    timeout: 15_000,
  });
  await expect(banner).toHaveClass(/dw-warning/);
  await afterTwoFrames(page);

  expect(await mainTop(), "showing the banner must not move the case content").toBe(before);
  // It is an overlay pinned to the bottom edge, so it moves nothing; and it stays dismissable.
  expect(await banner.evaluate((el) => getComputedStyle(el).position)).toBe("fixed");
  await page.locator("#diskWarnDismiss").click();
  await expect(banner).toBeHidden();
});

test("a toolbar badge appearing after load does not grow the header", async ({ page, demoCase }) => {
  test.setTimeout(120_000);
  // Wide enough that the toolbar shows full labels on one row, so a badge that does not fit
  // would wrap it to a second row unless the toolbar collapses to icons first.
  await page.setViewportSize({ width: 3840, height: 1000 });
  await openSettledCase(page, demoCase);
  await page.waitForLoadState("networkidle");
  await afterTwoFrames(page);

  const header = await page.evaluate(() => {
    const tb = document.getElementById("toolbarMain")!;
    // Free width in the row: the toolbar's width less every shown item and the 12px gaps.
    const shown = [...tb.children].filter((el) => el.getBoundingClientRect().width > 0);
    const used = shown.reduce((sum, el) => sum + el.getBoundingClientRect().width, 0);
    return {
      collapsed: tb.classList.contains("icons-only"),
      free: Math.round(tb.clientWidth - used - 12 * (shown.length - 1)),
      height: document.querySelector("header")!.offsetHeight,
    };
  });
  expect(header.collapsed, "precondition: full labels fit on one row at this width").toBe(false);

  // Size the badge while it is still hidden, then reveal it the way the Velociraptor monitor does
  // (style.display = ""). safe-dom.js turns that write into a class change, not a style attribute.
  // The badge is wider than the free space, so with full labels the row would wrap.
  await page.evaluate((width) => {
    const badge = document.getElementById("veloMonitorBadge")!;
    badge.style.display = "none";
    badge.textContent = "LIVE 1";
    badge.style.minWidth = `${width}px`;
  }, header.free + 120);
  await afterTwoFrames(page);
  await page.evaluate(() => {
    document.getElementById("veloMonitorBadge")!.style.display = "";
  });
  await afterTwoFrames(page);

  const after = await page.evaluate(() => ({
    collapsed: document.getElementById("toolbarMain")!.classList.contains("icons-only"),
    height: document.querySelector("header")!.offsetHeight,
  }));
  expect(after.collapsed, "the toolbar must collapse to icons when a badge appears").toBe(true);
  expect(after.height, "a badge appearing must not grow the header").toBe(header.height);
});
