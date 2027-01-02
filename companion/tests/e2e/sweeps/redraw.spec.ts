import type { Page } from "@playwright/test";
import { test, expect } from "../fixtures/test.js";
import { expectLedger, guardEgress, openCase, settle } from "./harness.js";

// Covers: NO USER STORY EXISTS.
// Drawing the case again must not bind a handler a second time: that is how one press comes to send two
// requests. Listeners are counted at addEventListener, so every panel is covered the day it lands.
// The init functions themselves are boot-only and are not re-run here.

async function countListeners(page: Page): Promise<void> {
  await page.addInitScript(() => {
    // How many live listeners of one type and body each target carries.
    const live = new WeakMap<EventTarget, Map<string, number>>();
    const bound = new WeakMap<object, WeakMap<EventTarget, string>>();
    const targetsSeen = new Set<EventTarget>();
    const add = EventTarget.prototype.addEventListener;
    const remove = EventTarget.prototype.removeEventListener;
    EventTarget.prototype.addEventListener = function (type, listener, options) {
      const opts = typeof options === "object" ? options : undefined;
      // A once or abortable listener retires itself. The browser ignores the very same function twice.
      if (typeof listener === "function" && !opts?.once && !opts?.signal && !bound.get(listener)?.has(this)) {
        const key = `${type} ${String(listener)}`;
        const keys = live.get(this) ?? new Map<string, number>();
        targetsSeen.add(this);
        keys.set(key, (keys.get(key) ?? 0) + 1);
        live.set(this, keys);
        const targets = bound.get(listener) ?? new WeakMap<EventTarget, string>();
        targets.set(this, key);
        bound.set(listener, targets);
      }
      return add.call(this, type, listener, options);
    };
    EventTarget.prototype.removeEventListener = function (type, listener, options) {
      const key = typeof listener === "function" ? bound.get(listener)?.get(this) : undefined;
      if (key && typeof listener === "function") {
        const keys = live.get(this)!;
        keys.set(key, (keys.get(key) ?? 1) - 1);
        bound.get(listener)!.delete(this);
      }
      return remove.call(this, type, listener, options);
    };
    (window as unknown as { __counts: () => Array<[string, number]> }).__counts = () => {
      const sum = new Map<string, number>();
      for (const target of targetsSeen) {
        // A node drawn afresh starts with no listeners of its own, so it is counted by its place.
        if (target instanceof Element && !target.isConnected) continue;
        const where =
          target === window
            ? "window"
            : target === document
              ? "document"
              : target instanceof Element
                ? `#${target.closest("[id]")?.id ?? "?"}`
                : "";
        if (!where) continue;
        for (const [key, n] of live.get(target)!) {
          const k = `${where} ${key}`;
          sum.set(k, Math.max(sum.get(k) ?? 0, n));
        }
      }
      return [...sum];
    };
  });
}

const counts = (page: Page) =>
  page.evaluate(() => (window as unknown as { __counts: () => Array<[string, number]> }).__counts());

test("redraw: drawing the case again binds no handler twice", async ({ page, context, demoCase }) => {
  test.setTimeout(200_000);
  await guardEgress(context);
  await countListeners(page);
  await openCase(page, demoCase);
  const redraw = async () => {
    await page.evaluate(
      (id) =>
        (window as unknown as { proceedConnect(c: string, o: object): void }).proceedConnect(id, {
          remembered: true,
        }),
      demoCase,
    );
    await settle(page);
    await page.waitForTimeout(3_000); // debounced panel reloads
    return new Map(await counts(page));
  };
  // Panels load late, and their first binding is no fault: only what a later draw adds again is.
  const before = await redraw();
  expect(before.size, "listeners counted on the loaded page").toBeGreaterThan(100);
  const after = await redraw();
  const found = new Map<string, string>();
  for (const [key, n] of after) {
    const was = before.get(key);
    const [where, type] = key.split(" ");
    if (was && n > was)
      found.set(`redraw ${where} ${type}`, `${was} listener(s) before a second draw of the case, ${n} after`);
  }
  expectLedger("redraw", found, (k) => k.startsWith("redraw "));
});
