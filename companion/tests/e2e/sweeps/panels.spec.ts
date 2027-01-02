import { test, expect } from "../fixtures/test.js";
import { expectLedger, guardEgress, openCase, settle } from "./harness.js";

// Covers: NO USER STORY EXISTS.
// Every panel of the demo case, opened, the graph views included:
//   bare-text        no visible text is only punctuation left over from a template with nothing in it
//   escapes-panel    an absolutely placed element is placed inside its own panel, so it scrolls with it
//   closed-box       a closed <details> is no taller than a heading (two lines at most)

test("every panel's text, placed elements and closed boxes", async ({ page, context, demoCase }) => {
  test.setTimeout(240_000);
  await guardEgress(context);
  await openCase(page, demoCase);
  const panels = await page.locator('main [id^="sec-"]').evaluateAll((els) => els.map((e) => e.id));
  expect(panels.length, "no panels were enumerated").toBeGreaterThan(20);
  // Panels load their data when they come into view.
  for (const id of panels) {
    await page.evaluate((i) => {
      const panel = document.getElementById(i);
      // A collapsed panel is opened the way the analyst opens it.
      if (panel?.classList.contains("collapsed")) panel.querySelector<HTMLElement>("h2")?.click();
      panel?.scrollIntoView();
    }, id);
    await settle(page, 1_000);
  }
  const closed = await page.evaluate(
    (ids) =>
      ids.flatMap((i): [string, string][] => {
        const panel = document.getElementById(i)!;
        if (panel.classList.contains("collapsed")) return [[`not-open ${i}`, "collapsed"]];
        return panel.checkVisibility() ? [] : [[`not-open ${i}`, "hidden"]];
      }),
    panels,
  );
  const found = await page.evaluate((ids) => {
    const out: [string, string][] = [];
    const name = (el: Element): string =>
      el.id ? `#${el.id}` : `${el.tagName.toLowerCase()}.${[...el.classList].join(".")}`;
    const shown = (el: Element) => el.checkVisibility({ visibilityProperty: true, opacityProperty: true });
    for (const id of ids) {
      const panel = document.getElementById(id);
      if (!panel) continue;
      // A pop-up that is closed is opened for a moment, to see where it lands.
      for (const el of panel.querySelectorAll<HTMLElement>("*")) {
        const style = getComputedStyle(el);
        // A modal dialog is drawn in the top layer, over the page by design.
        if (style.display !== "none" || style.position !== "absolute" || el.matches("dialog")) continue;
        if (!el.parentElement || !shown(el.parentElement)) continue;
        const own = el.style.display;
        el.style.display = "block";
        const against = el.offsetParent;
        if (!against || !panel.contains(against))
          out.push([`escapes-panel ${id} ${name(el)}`, against ? name(against) : "the page"]);
        el.style.display = own;
      }
      for (const el of panel.querySelectorAll("*")) {
        const box = el.getBoundingClientRect();
        // A 1px box is the screen-reader-only idiom.
        if (!shown(el) || box.width <= 1 || box.height <= 1) continue;
        const text = el.children.length ? "" : (el.textContent ?? "").trim();
        // A lone dash, slash or pipe marks an empty or divided value on purpose.
        if (/^[.,;:!?()[\]'"]+$/.test(text)) out.push([`bare-text ${id} ${name(el)}`, text]);
        if (el instanceof HTMLElement && getComputedStyle(el).position === "absolute") {
          const against = el.offsetParent;
          if (!against || !panel.contains(against))
            out.push([`escapes-panel ${id} ${name(el)}`, against ? name(against) : "the page"]);
        }
      }
    }
    for (const box of document.querySelectorAll<HTMLDetailsElement>("details:not([open])")) {
      const heading = box.querySelector<HTMLElement>(":scope > summary");
      if (!heading || !shown(heading)) continue;
      const style = getComputedStyle(heading);
      const line = parseFloat(style.lineHeight) || parseFloat(style.fontSize) * 1.5;
      const height = heading.getBoundingClientRect().height;
      if (height > line * 2.5) out.push([`closed-box ${name(box)}`, `${Math.round(height)}px of heading`]);
    }
    return out;
  }, panels);
  expectLedger("panels", new Map([...found, ...closed]));
});
