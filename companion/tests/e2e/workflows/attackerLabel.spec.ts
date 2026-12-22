import { test, expect } from "../fixtures/test.js";
import type { Page } from "@playwright/test";
import { revealSections } from "../fixtures/sections.js";

// Covers: US-516
// (feature-user-stories.csv) — #4029: an address labelled attacker raises its events to High: the question before a large change,
// Cancel, the row badge, and the way back. The events come from a real Okta import, one failed sign-in for
// each account so nothing aggregates, inside the demo case's scope, one more than the default limit of 200.

const BAD = "203.0.113.66";
const EVENTS = 201;

function oktaFailures(): string {
  return JSON.stringify(
    Array.from({ length: EVENTS }, (_, i) => ({
      uuid: `e2e-${i}`,
      published: new Date(Date.UTC(2026, 4, 16, 10, 0, i)).toISOString(),
      eventType: "user.session.start",
      displayMessage: "User login to Okta",
      severity: "WARN",
      actor: { id: `u${i}`, type: "User", alternateId: `user${i}@example.invalid`, displayName: `User ${i}` },
      client: { ipAddress: BAD },
      outcome: { result: "FAILURE", reason: "INVALID_CREDENTIALS" },
    })),
  );
}

async function severities(page: Page, caseId: string): Promise<Record<string, number>> {
  const res = await page.request.get(`/cases/${caseId}/state`);
  expect(res.status(), await res.text()).toBe(200);
  const state = (await res.json()) as {
    forensicTimeline?: Array<{
      severity: string;
      sources?: string[];
      canonical?: { labelAddresses?: unknown };
    }>;
  };
  const out: Record<string, number> = {};
  for (const e of state.forensicTimeline ?? [])
    if (e.canonical?.labelAddresses) out[e.severity] = (out[e.severity] ?? 0) + 1;
  return out;
}

async function openLabelled(page: Page, caseId: string): Promise<Record<string, number>> {
  const res = await page.request.post(`/cases/${caseId}/import`, {
    data: { filename: "okta-system-log.json", text: oktaFailures() },
  });
  expect(res.status(), await res.text()).toBe(202);
  await expect
    .poll(async () => Object.values(await severities(page, caseId)).reduce((a, b) => a + b, 0), {
      timeout: 30_000,
    })
    .toBe(EVENTS);
  await page.goto(`/dashboard?caseId=${encodeURIComponent(caseId)}`);
  await page.waitForLoadState("networkidle");
  await revealSections(page, "sec-iocs", "sec-timeline");
  await page.locator("#iocSignalBtn").click(); // the panel opens on "Signal only"
  return severities(page, caseId);
}
const selector = (page: Page) => page.locator(`.ioc-attr-sel[data-value="${BAD}"]`).first();

test("labelling an address asks, raises its events with a badge, and removing it returns them", async ({
  page,
  demoCase,
}) => {
  const before = await openLabelled(page, demoCase);
  const asked: string[] = [];
  page.on("dialog", (d) => {
    asked.push(d.message());
    void d.accept();
  });
  await selector(page).selectOption("attacker");
  await expect.poll(() => severities(page, demoCase), { timeout: 20_000 }).toEqual({ High: EVENTS });
  expect(asked[0]).toContain(`This raises ${EVENTS} events to High.`);
  await expect(page.locator("#toast")).toContainText(`${EVENTS} events raised to High`);
  const badge = page.locator(".ev-attacker-badge").first();
  await expect(badge).toBeVisible({ timeout: 15_000 });
  await expect(badge).toHaveAttribute("title", /Raised from (Low|Medium)/);

  await selector(page).selectOption("");
  await expect.poll(() => severities(page, demoCase), { timeout: 20_000 }).toEqual(before);
  expect(asked[1]).toContain(`returns ${EVENTS} events to their earlier grade`);
  await expect(page.locator(".ev-attacker-badge")).toHaveCount(0);
});

test("Cancel leaves the events and the selector as they were", async ({ page, demoCase }) => {
  const before = await openLabelled(page, demoCase);
  const dialog = page.waitForEvent("dialog");
  const chosen = selector(page).selectOption("attacker");
  await (await dialog).dismiss();
  await chosen;
  await expect(selector(page)).toHaveValue("");
  expect(await severities(page, demoCase)).toEqual(before);
  const labels = await page.request.get(`/cases/${demoCase}/ioc-attribution`);
  expect(await labels.json()).toEqual({});
});
