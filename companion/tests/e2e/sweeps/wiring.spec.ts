import type { BrowserContext, Page } from "@playwright/test";
import { test, expect } from "../fixtures/test.js";
import { collectErrors, expectLedger, guardEgress, openCase, overlayIds, settle } from "./harness.js";

// Covers: NO USER STORY EXISTS.
// Every kind of visible, enabled button on the page and in every dialog is pressed once. It must do
// something observable and send each write once (double binding is redraw.spec.ts). Writes are refused in the browser, so no press changes anything.

const SHARDS = 4;

interface Target {
  key: string;
  /** "" for the page, else the overlay to open first */
  overlay: string;
  /** key of the button that has to be pressed first to show this one */
  parent?: string;
}

interface Outcome {
  effect: boolean;
  writes: string[];
  overlays: string;
}

const rootOf = (key: string) => key.split(" > ")[0];
const shardOf = (key: string) =>
  [...rootOf(key)].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7) % SHARDS;

/** Tags every visible, enabled button with its kind; returns the kinds inside `overlay` (or the page). */
function visibleKinds(page: Page, overlay: string): Promise<string[]> {
  return page.evaluate((overlayId) => {
    const root = overlayId ? document.getElementById(overlayId)! : document.body;
    const kinds = new Set<string>();
    for (const b of root.querySelectorAll<HTMLButtonElement>(
      'button, [role="button"], input[type="button"]',
    )) {
      if (!overlayId && b.closest(".comment-overlay, .cmdp-overlay, .wiz-overlay")) continue;
      if (b.disabled || b.getAttribute("aria-disabled") === "true") continue;
      if (!b.checkVisibility({ visibilityProperty: true })) continue;
      const scope =
        b.parentElement?.closest("section[id], .comment-overlay, header[id], nav[id], [id]")?.id ?? "";
      const data = [...b.attributes]
        .map((a) => a.name)
        .filter((n) => n.startsWith("data-") && n !== "data-sweep");
      const label = data.length
        ? ""
        : (b.getAttribute("aria-label") || b.textContent || "").trim().replace(/\d+/g, "N").slice(0, 30);
      const kind = b.id ? `#${b.id}` : `${scope}/${[...b.classList].join(".")}[${data.join(",")}]${label}`;
      b.setAttribute("data-sweep", kind);
      kinds.add(kind);
    }
    return [...kinds];
  }, overlay);
}

async function instrument(context: BrowserContext): Promise<void> {
  await context.route("**/*", (route) => {
    const req = route.request();
    if (req.method() === "GET" || req.method() === "HEAD") return route.fallback();
    return route.fulfill({ status: 409, json: { error: "sweep: writes are refused" } });
  });
  await context.addInitScript(() => {
    const w = window as unknown as { __side: number };
    w.__side = 0;
    const count = () => {
      w.__side++;
    };
    window.open = () => (count(), null);
    window.print = count;
    Element.prototype.scrollIntoView = count;
    window.scrollTo = count as typeof window.scrollTo;
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: async () => count(), write: async () => count(), readText: async () => "" },
    });
    const click = HTMLInputElement.prototype.click;
    HTMLInputElement.prototype.click = function (this: HTMLInputElement) {
      if (this.type === "file") count();
      return click.call(this);
    };
  });
}

/** Of the buttons that appeared after a press, those in a menu or popover; the rest are redraws. */
function inPopup(page: Page, kind: string): Promise<boolean> {
  return page.evaluate(
    (k) =>
      !!document
        .querySelector(`[data-sweep="${CSS.escape(k)}"]`)
        ?.closest("[role=menu], [class*=menu], [class*=popover], [class*=popup], [class*=dropdown]"),
    kind,
  );
}

/** Close whatever the last press opened. */
async function reset(page: Page, overlay: string): Promise<void> {
  await page.keyboard.press("Escape");
  await page.evaluate((keep) => {
    (document.activeElement as HTMLElement | null)?.blur(); // so a press that moves focus is seen
    document.body.click(); // closes an open menu or popover
    for (const s of document.querySelectorAll("section.collapsed")) s.classList.remove("collapsed");
    for (const o of document.querySelectorAll(".comment-overlay, .cmdp-overlay, .wiz-overlay"))
      o.classList.toggle("open", o.id === keep);
    window.dispatchEvent(new Event("resize"));
  }, overlay);
}

async function press(page: Page, kind: string): Promise<Outcome | null> {
  const writes: string[] = [];
  let traffic = 0;
  const onRequest = (r: import("@playwright/test").Request) => {
    traffic++;
    if (r.method() !== "GET" && r.method() !== "HEAD") {
      writes.push(`${r.method()} ${new URL(r.url()).pathname} ${r.postData() ?? ""}`);
    }
  };
  const bump = () => void traffic++;
  page.on("request", onRequest);
  page.on("download", bump);
  page.on("filechooser", bump);
  page.on("dialog", bump);
  const clicked = await page.evaluate(async (k) => {
    const el = [...document.querySelectorAll<HTMLElement>(`[data-sweep="${CSS.escape(k)}"]`)].find((e) =>
      e.checkVisibility({ visibilityProperty: true }),
    );
    if (!el) return false;
    const w = window as unknown as {
      __side: number;
      __seen: number;
      __obs: MutationObserver;
      __noise: Set<Node>;
    };
    // Targets that change by themselves (polls, clocks) do not count as a reaction.
    const noise = new Set<Node>();
    const quiet = new MutationObserver((ms) => ms.forEach((m) => noise.add(m.target)));
    const opts = {
      subtree: true,
      childList: true,
      attributes: true,
      attributeOldValue: true,
      characterData: true,
    };
    quiet.observe(document.documentElement, opts);
    // Every click reaches the page's document handlers; what an inert element's click changes is theirs.
    const inert = document.body.appendChild(document.createElement("span"));
    inert.click();
    await new Promise((r) => setTimeout(r, 60));
    quiet.disconnect();
    inert.remove();
    const side = w.__side;
    const focus = document.activeElement;
    let mutated = 0;
    w.__obs = new MutationObserver((ms) => {
      for (const m of ms) {
        if (noise.has(m.target) || m.attributeName === "data-sweep") continue;
        // Writing an attribute's own value back is not a reaction.
        if (m.type === "attributes" && (m.target as Element).getAttribute(m.attributeName!) === m.oldValue)
          continue;
        mutated++;
      }
    });
    w.__obs.observe(document.documentElement, opts);
    const checked = () =>
      [...document.querySelectorAll<HTMLInputElement>("input, select")]
        .map((i) => `${i.checked}${i.value}`)
        .join();
    const before = checked();
    const url = location.href;
    // The current tab or choice, and "Fit" on a graph already fitted, rightly do nothing when pressed.
    // A help dot only shows its card on hover or focus; a11y/tooltips.spec.ts holds that.
    if (
      el.matches(
        '.q-tip, [aria-selected="true"], [aria-pressed="true"], .active, [aria-current], [id$="Fit"]',
      )
    )
      w.__side++;
    el.click();
    await new Promise((r) => setTimeout(r, 120));
    w.__obs.disconnect();
    w.__seen =
      mutated +
      (w.__side - side) +
      (document.activeElement !== focus && document.activeElement !== el ? 1 : 0) +
      (checked() !== before ? 1 : 0) +
      (location.href !== url ? 1 : 0);
    return true;
  }, kind);
  let outcome: Outcome | null = null;
  if (clicked) {
    await page.waitForTimeout(80);
    const seen = await page.evaluate(() => ({
      seen: (window as unknown as { __seen: number }).__seen,
      overlays: [...document.querySelectorAll(".comment-overlay.open, .cmdp-overlay.open, .wiz-overlay.open")]
        .map((o) => o.id)
        .join(),
    }));
    // A canvas export hands over its file later than any click handler.
    if (!seen.seen && !traffic) await page.waitForTimeout(700);
    outcome = { effect: seen.seen > 0 || traffic > 0, writes, overlays: seen.overlays };
  }
  page.off("request", onRequest);
  page.off("download", bump);
  page.off("filechooser", bump);
  page.off("dialog", bump);
  return outcome;
}

for (let shard = 0; shard < SHARDS; shard++) {
  test(`wiring: every button, part ${shard + 1} of ${SHARDS}`, async ({ page, context, demoCase }) => {
    test.setTimeout(900_000);
    await guardEgress(context);
    await instrument(context);
    const errors = collectErrors(page);
    page.on(
      "dialog",
      (d) => void (d.type() === "beforeunload" ? d.accept() : d.accept("alice").catch(() => {})),
    );
    const found = new Map<string, string>();

    await openCase(page, demoCase);
    const queue: Target[] = (await visibleKinds(page, "")).map((key) => ({ key, overlay: "" }));
    for (const overlay of await overlayIds(page)) {
      await reset(page, overlay);
      for (const kind of await visibleKinds(page, overlay)) queue.push({ key: kind, overlay });
    }
    await reset(page, "");
    expect(queue.length, "buttons enumerated from the live page").toBeGreaterThan(150);
    const known = new Set(queue.map((t) => t.key));
    const mine = queue.filter((t) => shardOf(t.key) === shard);
    let pressed = 0;

    const attempt = async (t: Target): Promise<Outcome | null> => {
      for (let tries = 0; tries < 2; tries++) {
        if (tries === 1) {
          await openCase(page, demoCase);
        }
        await reset(page, t.overlay);
        await visibleKinds(page, t.overlay);
        if (t.parent) {
          await press(page, t.parent);
          await visibleKinds(page, t.overlay);
        }
        const out = await press(page, t.key.split(" > ").pop()!);
        if (out) return out;
      }
      return null;
    };

    for (let i = 0; i < mine.length; i++) {
      const t = mine[i];
      const errorsBefore = errors.length;
      let out = await attempt(t);
      // A press can look dead while a panel is still loading: only one that is dead on a fresh page too is.
      if (out && !out.effect && !t.overlay) {
        await openCase(page, demoCase);
        out = await attempt(t);
      }
      if (!out) continue; // gone after a reload: it only exists in a state another press made
      pressed++;
      // A dialog opened by its class alone has no opener state, so only page buttons can be called dead.
      if (!out.effect && !t.overlay)
        found.set(`dead ${t.key}`, "pressing it changes nothing and sends nothing");
      const repeats = out.writes.filter((w, j) => out.writes.indexOf(w) !== j);
      if (repeats.length)
        found.set(`twice ${t.key}`, `one press sent ${repeats[0].slice(0, 120)} more than once`);
      for (const e of errors.slice(errorsBefore)) found.set(`error ${t.key}`, e.slice(0, 200));
      // Buttons in a menu this press opened are swept too, one level deep.
      if (!t.parent && !t.overlay && !out.overlays) {
        for (const child of await visibleKinds(page, "")) {
          if (known.has(child) || !(await inPopup(page, child))) continue;
          known.add(child);
          mine.push({ key: `${t.key} > ${child}`, overlay: "", parent: t.key });
        }
      }
    }
    expect(pressed, "buttons actually pressed").toBeGreaterThan(mine.length / 2);

    expectLedger("wiring", found, (k) => shardOf(k.slice(k.indexOf(" ") + 1)) === shard);
  });
}
