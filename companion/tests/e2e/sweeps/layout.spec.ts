import type { Page } from "@playwright/test";
import { test, expect } from "../fixtures/test.js";
import {
  expectLedger,
  guardEgress,
  openCase,
  overlayIds,
  setOverlay,
  settle,
  switchView,
  viewIds,
  collectErrors,
} from "./harness.js";

// Covers: NO USER STORY EXISTS.
// Generic layout rules, checked on every built-in view and every dialog at four widths, both themes.

const WIDTHS = [380, 768, 1280, 1920];
const THEMES = ["light", "dark"];

const setTheme = (page: Page, theme: string) =>
  page.evaluate((t) => document.documentElement.setAttribute("data-theme", t), theme);

/** [rule, element key] pairs that break a layout rule, inside `rootId` or the whole page. */
function inspect(page: Page, rootId: string | null): Promise<[string, string][]> {
  return page.evaluate((id) => {
    const out: [string, string][] = [];
    const root = id ? document.getElementById(id)! : document.body;
    const key = (el: Element): string => {
      const own = el.id ? `#${el.id}` : `${el.tagName.toLowerCase()}.${[...el.classList].join(".")}`;
      if (el.id) return own;
      const host = el.parentElement?.closest("[id]");
      return host ? `#${host.id} ${own}` : own;
    };
    const doc = document.documentElement;
    if (!id && doc.scrollWidth > doc.clientWidth + 1) out.push(["sideways-scroll", "page"]);
    const shown = (el: Element) => el.checkVisibility({ visibilityProperty: true, opacityProperty: true });
    const scrolls = (el: Element, stop: Element) => {
      for (let p: Element | null = el; p && p !== stop; p = p.parentElement)
        if (getComputedStyle(p).overflowX !== "visible") return true;
      return false;
    };
    const box = id ? root.firstElementChild!.getBoundingClientRect() : null;
    for (const el of root.querySelectorAll<HTMLElement>("*")) {
      if (!shown(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.width <= 1 || r.height <= 1) continue;
      const cs = getComputedStyle(el);
      if (el.hasAttribute("hidden") && el.getAttribute("hidden") !== "until-found")
        out.push(["hidden-shown", key(el)]);
      if (el.tagName === "BUTTON") {
        const pseudo = ["::before", "::after"].some((p) => {
          const s = getComputedStyle(el, p);
          return (
            !["none", "normal", '""'].includes(s.content) ||
            s.backgroundImage !== "none" ||
            s.maskImage !== "none"
          );
        });
        const icon = el.querySelector("svg, img, canvas") || cs.backgroundImage !== "none" || pseudo;
        const text = el.innerText.trim() && parseFloat(cs.fontSize) > 0;
        if (!text && !icon) out.push(["blank-button", key(el)]);
      }
      if (
        box &&
        el.matches("button, input, select, textarea, a[href]") &&
        !scrolls(el.parentElement!, root.firstElementChild!)
      ) {
        if (r.right > box.right + 1 || r.left < box.left - 1) out.push(["control-outside-dialog", key(el)]);
      }
      const ownText = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent!.trim());
      const clips = (v: string) => v === "hidden" || v === "clip";
      const cut =
        (clips(cs.overflowX) && el.scrollWidth > el.clientWidth + 1) ||
        (clips(cs.overflowY) && el.scrollHeight > el.clientHeight + 1 && cs.webkitLineClamp === "none");
      // A 1px box is the screen-reader-only idiom, not clipped text.
      if (ownText && cut && el.clientWidth > 1 && !el.closest("[title], [data-tooltip], [data-tip]")) {
        out.push(["clipped-text", key(el)]);
      }
    }
    if (id) {
      const b = box!;
      const x = Math.min(Math.max(b.left + b.width / 2, 0), innerWidth - 1);
      const y = Math.min(Math.max(b.top + Math.min(b.height, innerHeight) / 2, 0), innerHeight - 1);
      const top = document.elementFromPoint(x, y);
      if (b.width > 0 && top && !root.contains(top)) out.push(["dialog-covered", `#${id} by ${key(top)}`]);
    }
    return out;
  }, rootId);
}

function record(found: Map<string, string>, width: number, where: string, hits: [string, string][]): void {
  for (const [rule, el] of hits) {
    const k = `${width} ${rule} ${el}`;
    if (!found.has(k)) found.set(k, `first seen ${where}`);
  }
}

for (const width of WIDTHS) {
  test(`layout: every view at ${width}px, both themes`, async ({ page, context, demoCase }) => {
    test.setTimeout(300_000);
    await guardEgress(context);
    const errors = collectErrors(page);
    await openCase(page, demoCase);
    const views = await viewIds(page);
    expect(views.length, "views enumerated from the view menu").toBeGreaterThan(5);
    const found = new Map<string, string>();
    for (const view of views) {
      await page.setViewportSize({ width: 1280, height: 900 });
      await switchView(page, view);
      await settle(page, 1_000);
      {
        await page.setViewportSize({ width, height: 900 });
        await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
        for (const theme of THEMES) {
          await setTheme(page, theme);
          record(found, width, `${view} ${theme}`, await inspect(page, null));
        }
      }
    }
    expect(errors).toEqual([]);
    expectLedger("layout-views", found, (k) => k.startsWith(`${width} `));
  });

  test(`layout: every dialog at ${width}px, both themes`, async ({ page, context, demoCase }) => {
    test.setTimeout(400_000);
    await guardEgress(context);
    await openCase(page, demoCase);
    const ids = await overlayIds(page);
    const found = new Map<string, string>();
    {
      await page.setViewportSize({ width, height: 900 });
      for (const theme of THEMES) {
        await setTheme(page, theme);
        for (const id of ids) {
          await setOverlay(page, id, true);
          record(found, width, `${id} ${theme}`, await inspect(page, id));
          await setOverlay(page, id, false);
        }
      }
    }
    expectLedger("layout-dialogs", found, (k) => k.startsWith(`${width} `));
  });
}
