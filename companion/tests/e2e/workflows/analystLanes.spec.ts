import { test, expect } from "../fixtures/test.js";

// Covers: US-149
// (feature-user-stories.csv) — marking a false positive while the dashboard is open, and its
// preview, which must never wait behind the page's own background reads.
import type { Request } from "@playwright/test";

// #3620: the dashboard is served over HTTP/1.1, where the browser opens at most six connections to
// the server. Its background reads are meant to share four of them (the `panelLanes` pool), so two
// stay free for whatever the analyst clicks. On a large case, reads that skip the pool filled all
// six and an analyst's false-positive preview sat "Stalled" for over a minute, though the server
// answered it in 0.16 s.
//
// A seeded case answers in milliseconds, so this spec slows every background read down (the way a
// large case does) and counts how many the page has issued and not yet finished, per phase. That
// count is the app's own demand on the connection pool: anything above four takes one of the
// analyst's two.

const SLOW_READ_MS = 1500;
const BACKGROUND_BUDGET = 4;

// Static assets load once at page start and are not part of the case's request traffic; /auth/me
// is the head script's identity probe, sent before any module script runs.
const STATIC = /^\/(js|css|vendor|fonts|img|icons|favicon|dashboard(\.html)?$|auth\/me$)/;

function isBackgroundRead(req: Request, origin: string): boolean {
  const url = new URL(req.url());
  if (url.origin !== origin || req.method() !== "GET") return false;
  return !STATIC.test(url.pathname);
}

type Phase = "boot" | "afterOverlay" | "settled" | "afterMark";

test("after a mark is saved, background reads stay within the four-lane cap (#3620)", async ({
  page,
  demoCase,
  baseURL,
}) => {
  test.setTimeout(180_000);
  const origin = new URL(baseURL ?? "http://127.0.0.1:4788").origin;
  const open = new Set<Request>();
  let phase: Phase = "boot";
  const peaks: Record<Phase, { n: number; urls: string[] }> = {
    boot: { n: 0, urls: [] },
    afterOverlay: { n: 0, urls: [] },
    settled: { n: 0, urls: [] },
    afterMark: { n: 0, urls: [] },
  };

  // Background reads only (#3620): the reads that stay direct by design are left out — the case's
  // state download and its lifecycle list (the overlay waits for both; the lifecycle read shares the
  // /cases URL with the picker's list, so every /cases list is left out), and the lock-status
  // probes (the analyst's own pick, and the header chip's 4-second HEAD probe), and the saved
  // dashboard layouts, which the case-open fan-out is chosen from.
  const DIRECT = /^\/(cases\/[^/]+\/(state|lock-status)|cases|dashboard-views)$/;
  const bgOpen = new Set<Request>();
  let bgBootPeak = 0;
  let bgBootUrls: string[] = [];

  // The case's own reads while it opens, apart from the page's global start-up checks.
  const caseOpen = new Set<Request>();
  let caseOpenPeak = 0;
  let caseOpenUrls: string[] = [];
  const isCaseRead = (req: Request) => /^\/cases\/[^/]+\//.test(new URL(req.url()).pathname);

  // Every background read's start and end on one clock, so the peak after the overlay closes is
  // computed from the moment it actually closed, not from when the test noticed.
  const spans = new Map<Request, { start: number; end: number | null; url: string }>();
  const short = (req: Request) => new URL(req.url()).pathname.replace(/\/cases\/[^/]+/, "/cases/:id");

  page.on("request", (req) => {
    if (!isBackgroundRead(req, origin)) return;
    // The after-overlay sweep counts the same background set as the boot counter.
    if (!DIRECT.test(new URL(req.url()).pathname))
      spans.set(req, { start: Date.now(), end: null, url: short(req) });
    if (phase === "boot" && isCaseRead(req)) {
      caseOpen.add(req);
      if (caseOpen.size > caseOpenPeak) {
        caseOpenPeak = caseOpen.size;
        caseOpenUrls = [...caseOpen].map((r) =>
          new URL(r.url()).pathname.replace(/\/cases\/[^/]+/, "/cases/:id"),
        );
      }
    }
    if (phase === "boot" && !DIRECT.test(new URL(req.url()).pathname)) {
      bgOpen.add(req);
      if (bgOpen.size > bgBootPeak) {
        bgBootPeak = bgOpen.size;
        bgBootUrls = [...bgOpen].map(short);
      }
    }
    open.add(req);
    const p = peaks[phase];
    if (open.size > p.n) {
      p.n = open.size;
      p.urls = [...open].map((r) => new URL(r.url()).pathname.replace(/\/cases\/[^/]+/, "/cases/:id"));
    }
  });
  const settle = (req: Request) => {
    const span = spans.get(req);
    if (span && span.end === null) span.end = Date.now();
    open.delete(req);
    caseOpen.delete(req);
    bgOpen.delete(req);
  };
  page.on("requestfinished", settle);
  page.on("requestfailed", settle);

  await page.route("**/*", async (route) => {
    if (isBackgroundRead(route.request(), origin)) await new Promise((r) => setTimeout(r, SLOW_READ_MS));
    await route.continue();
  });

  // Quiet = nothing background in flight for a whole second.
  const quiet = async (maxMs: number) => {
    const until = Date.now() + maxMs;
    let since = Date.now();
    while (Date.now() < until) {
      if (open.size > 0) since = Date.now();
      else if (Date.now() - since >= 1_000) return;
      await page.waitForTimeout(100);
    }
  };

  // The case-load overlay covers the page until the case's state and lifecycle have loaded, so the
  // analyst's first chance to click is the moment it closes.
  // The page reports the close itself (polled every 10 ms), on the same clock as the spans.
  let overlayClosedAt = 0;
  await page.exposeFunction("__overlayClosed", () => {
    if (!overlayClosedAt) overlayClosedAt = Date.now();
  });
  await page.addInitScript(() => {
    let shown = false;
    const t = setInterval(() => {
      const o = document.getElementById("caseLoadingOverlay");
      if (!o) return;
      if (getComputedStyle(o).display !== "none") shown = true;
      else if (shown) {
        clearInterval(t);
        (window as unknown as { __overlayClosed: () => void }).__overlayClosed();
        // The analyst's first click: a false-positive preview, sent the moment the page is usable.
        const caseId = (document.getElementById("caseId") as HTMLInputElement | null)?.value ?? "";
        void fetch(`/cases/${encodeURIComponent(caseId)}/false-positive/preview?atClose=1`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            items: [{ kind: "finding", ref: "Synthetic finding" }],
            reason: "known-good-tool",
          }),
        });
      }
    }, 10);
  });
  // How long that click waited in the browser for a free connection, apart from the server's time.
  const atClose = page.waitForEvent("requestfinished", {
    predicate: (r) => r.url().includes("/false-positive/preview?atClose=1"),
    timeout: 90_000,
  });
  const overlay = page.locator("#caseLoadingOverlay");
  await page.goto(`/dashboard?caseId=${encodeURIComponent(demoCase)}`);
  await expect(page.locator("#caseId")).toHaveValue(demoCase);
  await expect(overlay).toBeVisible({ timeout: 30_000 });
  await expect(overlay).toBeHidden({ timeout: 60_000 });
  const clickQueuedMs = Math.round((await atClose).timing().requestStart);
  await quiet(60_000); // the case open has drained
  const drainedAt = Date.now();
  expect(overlayClosedAt, "the page never reported the overlay closing").toBeGreaterThan(0);
  // From the close the analyst can click: what was still in flight counts, and so does what started
  // next. Sweep every start and end in that window and keep the highest count.
  const inWindow = [...spans.values()].filter(
    (sp) => sp.start <= drainedAt && (sp.end ?? Infinity) > overlayClosedAt,
  );
  const marks = inWindow
    .flatMap((sp) => [
      { t: Math.max(sp.start, overlayClosedAt), d: 1, sp },
      { t: sp.end ?? Infinity, d: -1, sp },
    ])
    .sort((a, b) => a.t - b.t || a.d - b.d);
  const live = new Set<(typeof inWindow)[number]>();
  for (const m of marks) {
    if (m.d > 0) live.add(m.sp);
    else live.delete(m.sp);
    if (live.size > peaks.afterOverlay.n)
      peaks.afterOverlay = { n: live.size, urls: [...live].map((x) => x.url) };
  }
  phase = "settled";
  await page.waitForTimeout(6_000);

  // An analyst request sent while background reads are slow: how long did it wait in the browser?
  const preview = await page.evaluate(async (caseId) => {
    const t = performance.now();
    const r = await fetch(`/cases/${encodeURIComponent(caseId)}/false-positive/preview`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        items: [{ kind: "finding", ref: "Active Cobalt Strike C2 Beacon — Persistent Backdoor" }],
        reason: "known-good-tool",
      }),
    });
    await r.text();
    return { status: r.status, ms: Math.round(performance.now() - t) };
  }, demoCase);

  // A false-positive mark made elsewhere: the server pushes the change to this dashboard, which
  // refreshes what it shows — the moment the analyst's next preview used to stall behind.
  phase = "afterMark";
  const reloadedMarks = page.waitForRequest(
    (r) => r.method() === "GET" && /\/false-positive$/.test(new URL(r.url()).pathname),
    { timeout: 30_000 },
  );
  const mark = await page.request.post(`/cases/${encodeURIComponent(demoCase)}/false-positive`, {
    data: {
      kind: "finding",
      ref: "Active Cobalt Strike C2 Beacon — Persistent Backdoor",
      reason: "known-good-tool",
    },
  });
  expect(mark.ok()).toBe(true);
  await reloadedMarks; // the push really reached this dashboard
  await quiet(30_000);

  const report = (Object.keys(peaks) as Phase[])
    .map((k) => `${k}: ${peaks[k].n}\n    ${peaks[k].urls.join("\n    ")}`)
    .join("\n");
  console.log(
    `preview ${preview.status} in ${preview.ms} ms\nclick at overlay close queued ${clickQueuedMs} ms\n` +
      `background boot: ${bgBootPeak}\n    ${bgBootUrls.join("\n    ")}\ncaseOpen: ${caseOpenPeak}\n    ${caseOpenUrls.join("\n    ")}\n${report}`,
  );
  expect(preview.status).toBe(200);
  // The analyst's click at the overlay's close never waited behind a (slowed) background read.
  expect(clickQueuedMs, report).toBeLessThan(SLOW_READ_MS);
  // Page start-up and case open together: background reads stay within the four lanes.
  expect(bgBootPeak, bgBootUrls.join("\n")).toBeLessThanOrEqual(BACKGROUND_BUDGET);
  expect(peaks.afterOverlay.n, report).toBeLessThanOrEqual(BACKGROUND_BUDGET);
  expect(peaks.settled.n, report).toBeLessThanOrEqual(BACKGROUND_BUDGET);
  expect(peaks.afterMark.n, report).toBeLessThanOrEqual(BACKGROUND_BUDGET);
});
