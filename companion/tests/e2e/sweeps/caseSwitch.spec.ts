import type { BrowserContext, Page, Route } from "@playwright/test";
import { test, expect, caseIdFor } from "../fixtures/test.js";
import { seedDemoCase } from "../fixtures/api.js";
import { APP, expectLedger, guardEgress, openCase, settle } from "./harness.js";

// Covers: NO USER STORY EXISTS.
// Nothing of the case being left may show, stay in a field, or travel in a request once another case
// is on screen, also when the old case's answers arrive after the switch. Every case read is marked in the browser with that case's canary word (every prose
// string of every JSON answer), so a record kind added tomorrow is marked the day it lands.

const CANARY = { a: "zzalpha", b: "zzbravo" } as const;

interface Cases {
  a: string;
  b: string;
}

type Mode = "pass" | "hold";

interface Net {
  mode: Record<string, Mode>;
  held: Array<() => Promise<void>>;
}

function mark(value: unknown, word: string): unknown {
  if (typeof value === "string") return /\S \S/.test(value) ? `${value} ${word}` : value;
  if (Array.isArray(value)) return value.map((v) => mark(v, word));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, mark(v, word)]));
  }
  return value;
}

async function serve(route: Route, word: string): Promise<void> {
  const response = await route.fetch();
  if (!(response.headers()["content-type"] ?? "").includes("json")) return route.fulfill({ response });
  return route.fulfill({ response, json: mark(await response.json(), word) });
}

async function network(context: BrowserContext, cases: Cases): Promise<Net> {
  const net: Net = { mode: { [cases.a]: "pass", [cases.b]: "pass" }, held: [] };
  // Live state frames would repaint with unmarked data and hide a leak.
  await context.routeWebSocket(/\/ws/, () => {});
  for (const [id, word] of [
    [cases.a, CANARY.a],
    [cases.b, CANARY.b],
  ]) {
    await context.route(
      (url) => url.pathname.includes(id),
      (route) => {
        const req = route.request();
        if (
          req.method() !== "GET" ||
          req.url().includes("lock-status") ||
          req.resourceType() === "document"
        ) {
          return route.fallback();
        }
        const answer = () => serve(route, word).catch(() => {});
        if (net.mode[id] === "hold") return void net.held.push(answer);
        return answer();
      },
    );
  }
  return net;
}

async function seedPair(testInfo: Parameters<typeof caseIdFor>[1]): Promise<Cases> {
  const cases = { a: caseIdFor("canaryalpha", testInfo), b: caseIdFor("canarybravo", testInfo) };
  for (const id of [cases.a, cases.b]) {
    await seedDemoCase(APP, id);
    // Records the seed does not create, through the analyst's own write routes.
    for (const [path, body] of [
      ["comments", { targetType: "finding", targetId: "f001", text: "note from alice", author: "alice" }],
      ["tags", { targetType: "finding", targetId: "f001", label: "seen by alice", author: "alice" }],
      ["notebook", { text: "notebook entry from alice", author: "alice" }],
      ["hypotheses", { title: "alice hypothesis to test", description: "a theory to test" }],
    ] as const) {
      const res = await fetch(`${APP}/cases/${id}/${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.ok, `${path}: ${res.status}`).toBe(true);
    }
  }
  return cases;
}

// The mark goes out from the same task as the switch, so "sent after the switch" means that: a read
// the previous case started just before is not counted.
const SWITCH_MARK = "dfir-sweep-switch";
const connect = (page: Page, id: string) =>
  page.evaluate(
    ([c, mark]) => {
      console.info(mark);
      (window as unknown as { proceedConnect(c: string, o: object): void }).proceedConnect(c, {
        remembered: true,
      });
    },
    [id, SWITCH_MARK],
  );

/** Where `words` are still visible or held in a field. */
function traces(page: Page, words: string[]): Promise<[string, string][]> {
  return page.evaluate((needles) => {
    const out: [string, string][] = [];
    const hit = (s: string | null | undefined) => !!s && needles.some((n) => s.includes(n));
    // The case picker lists every case by name; that is its job.
    const listing = (el: Element) =>
      !!el.closest("#caseList, #casePickerList, [role=listbox], #caseMismatchBanner");
    const at = (el: Element) => {
      const host = el.closest("[id]");
      return host ? `#${host.id}` : el.tagName.toLowerCase();
    };
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const el = n.parentElement!;
      if (!hit(n.textContent) || el.tagName === "SCRIPT" || listing(el)) continue;
      if (el.tagName === "OPTION" || el.checkVisibility({ visibilityProperty: true })) {
        if (el.tagName === "OPTION" && !el.parentElement?.checkVisibility()) continue;
        out.push([`text ${at(el)}`, n.textContent!.trim().slice(0, 100)]);
      }
    }
    for (const f of document.querySelectorAll<HTMLInputElement>("input, textarea, select")) {
      if (hit(f.value) && !listing(f)) out.push([`field ${at(f)}`, f.value.slice(0, 100)]);
    }
    for (const el of document.querySelectorAll("[title]")) {
      if (hit(el.getAttribute("title")) && el.checkVisibility() && !listing(el))
        out.push([`title ${at(el)}`, el.getAttribute("title")!.slice(0, 100)]);
    }
    return out;
  }, words);
}

/**
 * Types into every field of the page, as an analyst would leave drafts behind, except the ones
 * js/dashboard-case-drafts.js names as global. Returns what went where.
 */
function typeEverywhere(page: Page, word: string): Promise<Record<string, string>> {
  return page.evaluate((w) => {
    const drafts = (window as unknown as { DfirCaseDrafts: Record<string, Record<string, string>> })
      .DfirCaseDrafts;
    const samples: Record<string, string> = {
      number: "73",
      date: "2031-03-04",
      "datetime-local": "2031-03-04T05:06",
    };
    const typed: Record<string, string> = {};
    for (const f of document.querySelectorAll<HTMLInputElement>("input, textarea")) {
      const type = f.type;
      if (!["textarea", "text", "search", "email", "url", "password", ...Object.keys(samples)].includes(type))
        continue;
      const global =
        f.id.startsWith("env-") ||
        f.id in drafts.GLOBAL_FIELDS ||
        Object.keys(drafts.GLOBAL_AREAS).some((area) => f.closest(`#${area}`));
      if (global || f.disabled || f.readOnly || f.id === "caseId") continue;
      f.value = samples[type] ?? `${w} draft`;
      if (f.id) typed[f.id] = f.value;
      f.dispatchEvent(new Event("input", { bubbles: true }));
    }
    return typed;
  }, word);
}

interface Scenario {
  /** the case that ends up on screen, and the one that must be gone */
  run(page: Page, net: Net, cases: Cases, watch: () => void): Promise<{ gone: "a" | "b" }>;
}

async function loadMarked(page: Page, id: string, word: string): Promise<void> {
  await openCase(page, id);
  const shown = await traces(page, [word]);
  expect(shown.length, "the canary must be on screen, or this sweep proves nothing").toBeGreaterThan(10);
}

const SCENARIOS: Record<string, Scenario> = {
  "a-b-a-full": {
    async run(page, _net, cases, watch) {
      await loadMarked(page, cases.a, CANARY.a);
      await connect(page, cases.b);
      await expect
        .poll(async () => (await traces(page, [CANARY.b])).length, { timeout: 30_000 })
        .toBeGreaterThan(10);
      await settle(page);
      watch();
      await connect(page, cases.a);
      await expect
        .poll(async () => (await traces(page, [CANARY.a])).length, { timeout: 30_000 })
        .toBeGreaterThan(10);
      await settle(page);
      return { gone: "b" };
    },
  },
  "a-b-a": {
    async run(page, net, cases, watch) {
      await loadMarked(page, cases.a, CANARY.a);
      net.mode[cases.b] = "hold";
      await connect(page, cases.b);
      await page.waitForTimeout(1_500);
      watch();
      await connect(page, cases.a);
      await expect(page.locator("#sec-timeline .ev-row").first()).toBeAttached({ timeout: 30_000 });
      await settle(page);
      expect(net.held.length, "answers of the case being left were held").toBeGreaterThan(3);
      net.mode[cases.b] = "pass";
      for (const answer of net.held.splice(0)) await answer();
      await settle(page);
      return { gone: "b" };
    },
  },
  "a-b-a-quick": {
    async run(page, _net, cases, watch) {
      await loadMarked(page, cases.a, CANARY.a);
      await connect(page, cases.b);
      await page.waitForTimeout(700);
      watch();
      await connect(page, cases.a);
      await expect(page.locator("#sec-timeline .ev-row").first()).toBeAttached({ timeout: 30_000 });
      await settle(page);
      return { gone: "b" };
    },
  },
  "a-drafts": {
    async run(page, _net, cases, watch) {
      await loadMarked(page, cases.a, CANARY.a);
      const typed = await typeEverywhere(page, CANARY.a);
      expect(Object.keys(typed).length, "the page has fields to type into").toBeGreaterThan(60);
      watch();
      await connect(page, cases.b);
      await expect(page.locator("#sec-timeline .ev-row").first()).toBeAttached({ timeout: 30_000 });
      await settle(page);
      const carried = await page.evaluate(
        (values) =>
          Object.entries(values)
            .filter(([id, v]) => (document.getElementById(id) as HTMLInputElement | null)?.value === v)
            .map(([id]) => id),
        typed,
      );
      expect(carried, "fields of the next case still holding what was typed").toEqual([]);
      return { gone: "a" };
    },
  },
  "a-answers-late": {
    async run(page, net, cases, watch) {
      await page.goto("/dashboard");
      net.mode[cases.a] = "hold";
      await connect(page, cases.a);
      await page.waitForTimeout(1_500);
      watch();
      await connect(page, cases.b);
      await expect(page.locator("#sec-timeline .ev-row").first()).toBeAttached({ timeout: 30_000 });
      await settle(page);
      expect(net.held.length, "answers of the case being left were held").toBeGreaterThan(3);
      net.mode[cases.a] = "pass";
      for (const answer of net.held.splice(0)) await answer();
      await settle(page);
      return { gone: "a" };
    },
  },
  "a-panels-late": {
    async run(page, net, cases, watch) {
      await loadMarked(page, cases.a, CANARY.a);
      net.mode[cases.a] = "hold";
      await connect(page, cases.a);
      await page.waitForTimeout(1_500);
      watch();
      await connect(page, cases.b);
      await expect(page.locator("#sec-timeline .ev-row").first()).toBeAttached({ timeout: 30_000 });
      await settle(page);
      expect(net.held.length, "answers of the case being left were held").toBeGreaterThan(3);
      net.mode[cases.a] = "pass";
      for (const answer of net.held.splice(0)) await answer();
      await settle(page);
      return { gone: "a" };
    },
  },
};

// Which requests a scenario judges. A quick switch leaves reads of the case just left waiting for a
// free connection, and they still go out (open); timing decides which, so no ledger entry fits.
// Drafts are typed with their debounced requests still pending: those belong to the typed-in case.
const JUDGED: Record<string, (url: string, gone: string) => boolean> = {
  "a-b-a-quick": () => false,
  "a-drafts": (url, gone) => !url.includes(gone),
};

for (const [name, scenario] of Object.entries(SCENARIOS)) {
  test(`case switch: nothing is carried over (${name})`, async ({ page, context }, testInfo) => {
    test.setTimeout(240_000);
    await guardEgress(context);
    const cases = await seedPair(testInfo);
    const net = await network(context, cases);
    page.on("dialog", (d) => void d.dismiss().catch(() => {}));
    const sent: string[] = [];
    let watching = false;
    let armed = false;
    page.on("console", (m) => {
      if (armed && m.text() === SWITCH_MARK) watching = true;
    });
    page.on("request", (r) => {
      if (watching) sent.push(`${r.method()} ${r.url()} ${r.postData() ?? ""}`);
    });
    const { gone } = await scenario.run(page, net, cases, () => {
      armed = true;
    });
    await expect(page.locator("#caseId")).toHaveValue(cases[gone === "a" ? "b" : "a"]);
    const words = [CANARY[gone], cases[gone]];
    const found = new Map<string, string>();
    for (const [where, text] of await traces(page, words)) found.set(`${name} ${where}`, text);
    for (const s of sent
      .filter((r) => words.some((w) => decodeURIComponent(r).includes(w)))
      .filter((r) => JUDGED[name]?.(r.split(" ")[1], cases[gone]) ?? true)) {
      const shape = s.replace(APP, "").split("?")[0].split(" ").slice(0, 2).join(" ");
      const request = shape.split(cases[gone]).join(":old");
      found.set(`${name} request ${request}`, s.slice(0, 160));
    }
    expectLedger("case-switch", found, (k) => k.startsWith(`${name} `));
  });
}

// An answer to something the analyst pressed, not a read the switch itself starts: the marked reads
// above never hold it. The panel stays when the case changes, so only the page's own check of the
// case keeps the old answer out of it.
const LATE = "zzlate answer for the case left behind";

for (const [name, leaves] of [
  ["stays", false],
  ["leaves", true],
] as const) {
  test(`case switch: a late answer to a button press (analyst ${name})`, async ({ page, context }, info) => {
    test.setTimeout(240_000);
    await guardEgress(context);
    const cases = await seedPair(info);
    let release: () => Promise<void> = async () => {};
    const asked = new Promise<void>((heard) => {
      void context.route(
        (url) => url.pathname === `/cases/${cases.a}/memory/next-steps`,
        (route) => {
          release = () => route.fulfill({ status: 500, json: { error: LATE } });
          heard();
        },
      );
    });
    await openCase(page, cases.a);
    expect(await page.evaluate(() => typeof (globalThis as { DfirCaseGone?: unknown }).DfirCaseGone)).toBe(
      "function",
    );
    await page.evaluate(() => (globalThis as unknown as { doMemNextSteps(): void }).doMemNextSteps());
    await asked;
    if (leaves) {
      await connect(page, cases.b);
      await expect(page.locator("#sec-timeline .ev-row").first()).toBeAttached({ timeout: 30_000 });
      await settle(page);
    }
    await release();
    await settle(page);
    const panel = page.locator("#memNextSteps");
    if (leaves) await expect(panel).not.toContainText(LATE);
    else await expect(panel).toContainText(LATE);
  });
}
