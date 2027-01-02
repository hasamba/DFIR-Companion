import type { Page, WebSocketRoute } from "@playwright/test";
import { test, expect } from "../fixtures/test.js";
import { expectLedger, guardEgress, openCase, overlayIds, setOverlay, settle } from "./harness.js";

// Covers: NO USER STORY EXISTS.
// A live update must not move the analyst's cursor. Every message type the dashboard handles (read
// from its own source) is pushed over the case's socket while a field in each section and each dialog
// holds focus; the same field must still be there with the same draft, focus and caret.

interface Live {
  push(): Promise<number>;
}

async function live(page: Page, caseId: string): Promise<Live> {
  let socket: WebSocketRoute | undefined;
  await page.routeWebSocket(/\/ws/, (ws) => {
    ws.connectToServer();
    socket = ws;
  });
  return {
    async push() {
      const source = await (await page.request.get("/js/dashboard-case-connect.js")).text();
      const types = [...new Set([...source.matchAll(/msg\.type === "([a-z_]+)"/g)].map((m) => m[1]))];
      expect(types.length, "message types read from the dashboard").toBeGreaterThan(25);
      const state = await (await page.request.get(`/cases/${caseId}/state`)).json();
      expect(socket, "the live socket").toBeDefined();
      for (const type of types) {
        if (type !== "state") socket!.send(JSON.stringify({ type, caseId, jobs: [] }));
      }
      socket!.send(JSON.stringify({ type: "state", state }));
      await settle(page);
      await page.waitForTimeout(2_000); // debounced panel reloads
      return types.length;
    },
  };
}

test("background refresh: focus and caret stay put", async ({ page, context, demoCase }) => {
  test.setTimeout(400_000);
  await guardEgress(context);
  await context.route("**/*", (route) =>
    ["GET", "HEAD"].includes(route.request().method())
      ? route.fallback()
      : route.fulfill({ status: 409, json: { error: "sweep: writes are refused" } }),
  );
  page.on("dialog", (d) => void d.dismiss().catch(() => {}));
  const updates = await live(page, demoCase);
  await openCase(page, demoCase);
  // One text field from every section and every dialog that has one.
  const pick = (rootId: string) =>
    page.evaluate((id) => {
      const field = [
        ...document.getElementById(id)!.querySelectorAll<HTMLInputElement>("input, textarea"),
      ].find(
        (f) =>
          !f.disabled &&
          !f.readOnly &&
          (f.tagName === "TEXTAREA" || ["", "text", "search"].includes(f.getAttribute("type") ?? "")) &&
          f.checkVisibility(),
      );
      if (!field) return false;
      field.value = "alice draft";
      field.focus();
      field.setSelectionRange(3, 3);
      (window as unknown as { __held: Element }).__held = field;
      return true;
    }, rootId);
  const sections = await page.locator("section[id^=sec-]").evaluateAll((els) => els.map((e) => e.id));
  const roots = [
    ...sections.map((id) => ({ id, overlay: false })),
    ...(await overlayIds(page)).map((id) => ({ id, overlay: true })),
  ];
  const found = new Map<string, string>();
  let tried = 0;
  for (const root of roots) {
    if (root.overlay) await setOverlay(page, root.id, true);
    if (await pick(root.id)) {
      tried++;
      await updates.push();
      const kept = await page.evaluate(() => {
        const held = (window as unknown as { __held: HTMLInputElement }).__held;
        if (!held.isConnected) return "the field was replaced";
        if (document.activeElement !== held) return "focus left the field";
        if (held.value !== "alice draft") return "the draft changed";
        return held.selectionStart === 3 ? "" : "the caret moved";
      });
      if (kept) found.set(`focus ${root.id}`, kept);
    }
    if (root.overlay) await setOverlay(page, root.id, false);
  }
  expect(tried, "sections and dialogs with a text field").toBeGreaterThan(10);
  expectLedger("background-refresh", found);
});
