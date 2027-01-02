import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { BrowserContext, Page } from "@playwright/test";
import { expect } from "../fixtures/test.js";
import { waitForCaseRendered } from "../fixtures/sections.js";

// Shared by the generic dashboard sweeps. Every sweep enumerates from the live page or the served
// source, never from a hand list, and compares what it found with a ledger that can only shrink.

export const APP = "http://127.0.0.1:4788";

/** Nothing the browser does may leave the machine. Returns the list of blocked URLs. */
export async function guardEgress(context: BrowserContext): Promise<string[]> {
  const blocked: string[] = [];
  await context.route(
    (url) => /^https?:$/.test(url.protocol) && url.origin !== APP,
    (route) => {
      blocked.push(route.request().url());
      return route.abort();
    },
  );
  await context.addInitScript(() => {
    window.open = () => null;
    window.print = () => {};
  });
  return blocked;
}

/** Uncaught errors, unhandled rejections and console errors. A refused request's own log line is not one. */
export function collectErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`uncaught: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() !== "error") return;
    if (/^Failed to load resource|net::ERR_|WebSocket/.test(m.text())) return;
    errors.push(`console: ${m.text()}`);
  });
  return errors;
}

/** Let request-driven work finish. Polling panels keep the network busy, so idle is best effort. */
export async function settle(page: Page, idleMs = 5_000): Promise<void> {
  await page.waitForLoadState("networkidle", { timeout: idleMs }).catch(() => {});
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
}

export async function viewIds(page: Page): Promise<string[]> {
  await expect(page.locator("#dashViewMenu .dv-item[data-view]").first()).toBeAttached();
  const ids = await page
    .locator("#dashViewMenu .dv-item[data-view]")
    .evaluateAll((els) => els.map((e) => (e as HTMLElement).dataset.view ?? ""));
  return [...new Set(ids.filter(Boolean))];
}

export async function switchView(page: Page, view: string): Promise<void> {
  // Dispatched rather than clicked: at some widths the menu button is folded into another menu.
  await page.evaluate((v) => {
    const menu = document.getElementById("dashViewMenu")!;
    if (!menu.querySelector(`.dv-item[data-view="${v}"]`)) document.getElementById("dashViewBtn")!.click();
    (menu.querySelector(`.dv-item[data-view="${v}"]`) as HTMLElement).click();
  }, view);
}

/** The seeded case in the Analyst view, which shows every section. */
export async function openCase(page: Page, caseId: string): Promise<void> {
  await page.goto(`/dashboard?caseId=${encodeURIComponent(caseId)}`);
  await waitForCaseRendered(page, caseId);
  await viewIds(page);
  await switchView(page, "analyst");
  await settle(page, 2_000);
}

export async function overlayIds(page: Page): Promise<string[]> {
  const ids = await page
    .locator(".comment-overlay, .cmdp-overlay, .wiz-overlay")
    .evaluateAll((els) => els.map((e) => e.id));
  expect(ids.length, "no dialogs were enumerated").toBeGreaterThan(20);
  expect(ids.every(Boolean), "every dialog needs an id so the sweeps can name it").toBe(true);
  return ids;
}

export async function setOverlay(page: Page, id: string, open: boolean): Promise<void> {
  await page.evaluate(
    ([i, o]) => document.getElementById(i as string)?.classList.toggle("open", o as boolean),
    [id, open] as const,
  );
}

/**
 * Compare findings with ledger/<name>.json ({ key: reason }). A new finding fails, and so does an
 * entry that no longer happens, so the ledger only shrinks. `owns` limits the stale check to the
 * keys this test can produce. SWEEP_RECORD=<dir> writes the findings for triage.
 */
export function expectLedger(
  name: string,
  found: ReadonlyMap<string, string>,
  owns: (key: string) => boolean = () => true,
): void {
  const record = process.env.SWEEP_RECORD;
  if (record) {
    writeFileSync(
      join(record, `${name}-${process.pid}-${Date.now()}.json`),
      JSON.stringify(Object.fromEntries(found), null, 1),
    );
  }
  const file = join(import.meta.dirname, "ledger", `${name}.json`);
  const ledger: Record<string, string> = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : {};
  const fresh = [...found].filter(([k]) => !(k in ledger)).map(([k, d]) => `${k}  ->  ${d}`);
  const stale = Object.keys(ledger).filter((k) => owns(k) && !found.has(k));
  expect(fresh, `new defects (fix them; ledger/${name}.json is only for today's)`).toEqual([]);
  expect(stale, `fixed or gone: delete these from ledger/${name}.json`).toEqual([]);
}
