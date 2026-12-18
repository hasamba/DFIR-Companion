import { test, expect } from "../fixtures/test.js";
import type { Page } from "@playwright/test";
import { revealSections, waitForCaseRendered } from "../fixtures/sections.js";

// Covers: NO USER STORY EXISTS.
// feature-user-stories.csv has no accessibility stories — only US-216 and US-220 mention it,
// incidentally, about single controls. The a11y suite is gated by scripts/a11y-ledger.json
// instead. Mapping these to feature ids would misrepresent both.
//

// #3814: the Forensic Timeline sort arrows were 24x6 px and drawn in a border token (1.67:1 on the
// light header), and the AI agents toolbar button's accessible name did not contain its visible
// text. A static CSS test cannot see the rendered box or the computed colours, so these run in a
// real browser, in the light and the dark theme.

interface ArrowMetrics {
  width: number;
  height: number;
  contrast: number;
}

async function openTheme(page: Page, caseId: string, theme: "light" | "dark"): Promise<void> {
  await page.addInitScript((t) => localStorage.setItem("dfir-theme", t), theme);
  await page.goto(`/dashboard?caseId=${encodeURIComponent(caseId)}`);
  await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
  await waitForCaseRendered(page, caseId);
  await revealSections(page, "sec-timeline");
  await expect(page.locator('#sec-timeline .tl-arrow[data-sortkey="date"]').first()).toBeVisible();
}

/** Size of every visible inactive sort arrow and the contrast of its glyph on the header behind it. */
async function arrowMetrics(page: Page): Promise<ArrowMetrics[]> {
  return page.locator("#sec-timeline .tl-arrow:not(.active)").evaluateAll((arrows) => {
    // Resolve any CSS colour (color-mix, oklab, rgb) to sRGB bytes through a 1x1 canvas.
    const ctx = document.createElement("canvas").getContext("2d", { willReadFrequently: true })!;
    const rgba = (css: string): number[] => {
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = css;
      ctx.fillRect(0, 0, 1, 1);
      return [...ctx.getImageData(0, 0, 1, 1).data];
    };
    const background = (el: Element | null): number[] => {
      for (let n = el; n; n = n.parentElement) {
        const c = rgba(getComputedStyle(n).backgroundColor);
        if (c[3] === 255) return c;
      }
      return [255, 255, 255, 255];
    };
    const lum = ([r, g, b]: number[]): number => {
      const ch = (v: number) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b);
    };
    const shown = arrows.filter((a) => a.getClientRects().length > 0);
    return shown.map((a) => {
      const r = a.getBoundingClientRect();
      const fg = lum(rgba(getComputedStyle(a).color));
      const bg = lum(background(a.parentElement));
      const contrast = (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05);
      return { width: r.width, height: r.height, contrast };
    });
  });
}

for (const theme of ["light", "dark"] as const) {
  test(`timeline sort arrows are 24x24 and readable at 4.5:1 (${theme} theme)`, async ({
    page,
    demoCase,
  }) => {
    await openTheme(page, demoCase, theme);
    // The header re-renders as the case loads; wait until its arrows are laid out.
    await expect
      .poll(async () => (await arrowMetrics(page)).length, {
        message: "the header shows inactive sort arrows",
      })
      .toBeGreaterThan(0);
    const arrows = await arrowMetrics(page);
    for (const a of arrows) {
      expect(a.width).toBeGreaterThanOrEqual(24);
      expect(a.height).toBeGreaterThanOrEqual(24);
      expect(a.contrast).toBeGreaterThanOrEqual(4.5);
    }
  });
}

test("the AI agents button's accessible name contains its visible text", async ({ page }) => {
  await page.goto("/dashboard");
  const btn = page.locator("#aiAgentBtn");
  const { visible, name } = await btn.evaluate((el) => ({
    visible: (el as HTMLElement).innerText.trim(),
    name: el.getAttribute("aria-label") ?? (el.textContent ?? "").trim(),
  }));
  expect(visible.length, "the button shows text").toBeGreaterThan(0);
  expect(name.toLowerCase()).toContain(visible.toLowerCase());
});
