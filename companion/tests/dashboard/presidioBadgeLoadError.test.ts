import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3513 — a failed read of the Presidio approval queue showed its error only inside the Anonymization
// panel. On a failed FIRST load the header "⚠ Presidio" badge stayed hidden, so an analyst who never
// opened that panel never learned the queue could not be read. Now the badge shows an error state
// (reason in its tooltip and description, announced once), opens Anonymization on click as before,
// and the next successful read restores the normal badge.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn>;
const DEFAULT_TIP = "Presidio found value(s) this case hasn't seen before.";

function load(opts: { helper?: boolean; painter?: boolean } = {}) {
  const { helper = true, painter = true } = opts;
  const p = fakePage();
  const files = ["dashboard-escape.js", "dashboard-values.js"];
  if (helper) files.push("dashboard-load-error.js");
  if (painter) files.push("dashboard-presidio-badge.js");
  const badge = p.el("presidioPendingBadge");
  badge.dataset.tip = DEFAULT_TIP;
  badge.style.display = "none";
  const attrs: Record<string, string> = {};
  badge.setAttribute = (name: string, value: string) => {
    if (name.startsWith("data-")) badge.dataset[name.slice(5)] = value;
    else attrs[name] = value;
  };
  (badge as unknown as { removeAttribute: (n: string) => void }).removeAttribute = (name: string) => {
    delete attrs[name];
  };
  const api = loadDashboardModule<Api>("dashboard-presidio.js", files, p.globals);
  const live = () => p.el("presidioPendingBadgeLive").textContent;
  return { p, api, badge, attrs, live };
}
const req = (p: ReturnType<typeof fakePage>, nth = -1): Pending => {
  const all = p.requests.filter((r) => r.url.includes("/presidio-pending"));
  return all[nth < 0 ? all.length + nth : nth];
};
const pending = (...values: string[]) => ({
  pending: values.map((value) => ({ value, entityType: "PERSON", score: 0.9, category: "USER" })),
});
const boom = (r: Pending, status = 503) => r.answer({ error: "<img src=x onerror=alert(1)>" }, false, status);

describe("Presidio header badge on a failed queue read (#3513)", () => {
  it("a failed first load shows the badge in an error state with the reason in the tooltip", async () => {
    const { p, api, badge, attrs, live } = load();
    api.loadPresidioPending("CASE-A");
    boom(req(p), 503);
    await drainAll();
    expect(badge.style.display).toBe("");
    expect(badge.textContent).toBe("⚠ Presidio: could not load");
    expect(badge.dataset.tip).toMatch(/Could not read the Presidio approval queue \(HTTP 503\)/);
    expect(badge.dataset.tip).toMatch(/Anonymization/);
    // The server's own message is never shown (it can be an exception string).
    expect(badge.dataset.tip).not.toContain("<img");
    // The visible label stays the button's name; the reason is a description, announced once.
    expect(attrs["aria-label"]).toBeUndefined();
    expect(attrs["aria-description"]).toMatch(/HTTP 503/);
    expect(live()).toMatch(/Could not read the Presidio approval queue/);
  });

  it("the next successful read restores the normal badge and its tooltip", async () => {
    const { p, api, badge, attrs, live } = load();
    api.loadPresidioPending("CASE-A");
    boom(req(p));
    await drainAll();
    api.loadPresidioPending("CASE-A");
    req(p).answer({ pending: [] });
    await drainAll();
    expect(badge.style.display).toBe("none");
    expect(badge.dataset.tip).toBe(DEFAULT_TIP);
    expect(attrs["aria-description"]).toBeUndefined();
    expect(live()).toBe("");
    api.loadPresidioPending("CASE-A");
    req(p).answer(pending("jdoe", "asmith"));
    await drainAll();
    expect(badge.style.display).toBe("");
    expect(badge.textContent).toBe("⚠ Presidio: 2");
  });

  it("a failed refresh keeps the pending count beside the error", async () => {
    const { p, api, badge } = load();
    api.loadPresidioPending("CASE-A");
    req(p).answer(pending("jdoe", "asmith"));
    await drainAll();
    const list = p.el("presidioPending").innerHTML;
    api.loadPresidioPending("CASE-A");
    boom(req(p), 500);
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: 2 · could not refresh");
    expect(badge.dataset.tip).toMatch(/HTTP 500/);
    // Badge-only paint: the review rows are not rebuilt on a failure.
    expect(p.el("presidioPending").innerHTML).toBe(list);
  });

  it("a successful empty read followed by a failure still shows the error", async () => {
    const { p, api, badge } = load();
    api.loadPresidioPending("CASE-A");
    req(p).answer({ pending: [] });
    await drainAll();
    expect(badge.style.display).toBe("none");
    api.loadPresidioPending("CASE-A");
    req(p).answer({ unexpected: true }, true, 200);
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: could not load");
    expect(badge.dataset.tip).toMatch(/unexpected answer/);
  });

  it("a stale failure never overrides a newer success, either order", async () => {
    const { p, api, badge } = load();
    api.loadPresidioPending("CASE-A");
    api.loadPresidioPending("CASE-A");
    req(p, -1).answer(pending("jdoe"));
    await drainAll();
    boom(req(p, -2));
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: 1");
    // ...and an older success never clears a newer failure.
    api.loadPresidioPending("CASE-A");
    api.loadPresidioPending("CASE-A");
    boom(req(p, -1));
    await drainAll();
    req(p, -2).answer(pending("jdoe", "asmith"));
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: 1 · could not refresh");
  });

  it("a failure for a case left paints nothing, and a case switch clears the error", async () => {
    const { p, api, badge, live } = load();
    api.loadPresidioPending("CASE-A");
    boom(req(p));
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: could not load");
    p.switchCase("CASE-B");
    api.loadPresidioPending("CASE-B");
    expect(badge.style.display).toBe("none");
    expect(badge.dataset.tip).toBe(DEFAULT_TIP);
    expect(live()).toBe("");
    p.switchCase("CASE-C");
    boom(req(p));
    await drainAll();
    expect(badge.style.display).toBe("none");
  });

  it("a decision during the failure keeps the error until a queue read succeeds", async () => {
    const { p, api, badge } = load();
    api.loadPresidioPending("CASE-A");
    req(p).answer(pending("jdoe", "asmith"));
    await drainAll();
    api.loadPresidioPending("CASE-A");
    boom(req(p));
    await drainAll();
    api.setPresidioPending(pending("jdoe").pending);
    expect(badge.textContent).toBe("⚠ Presidio: 1 · could not refresh");
    api.setPresidioPending([]);
    expect(badge.textContent).toBe("⚠ Presidio: could not load");
  });

  it("without the shared helper a network failure and a non-JSON 503 still show the error", async () => {
    const { p, api, badge } = load({ helper: false });
    api.loadPresidioPending("CASE-A");
    req(p).fail();
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: could not load");
    expect(badge.dataset.tip).toMatch(/the server did not answer/);
    api.loadPresidioPending("CASE-A");
    req(p).answer("not json", false, 503);
    await drainAll();
    expect(badge.dataset.tip).toMatch(/HTTP 503/);
  });

  it("without the badge painter the page does not throw and the count still paints", async () => {
    const { p, api, badge } = load({ painter: false });
    api.loadPresidioPending("CASE-A");
    boom(req(p));
    await drainAll();
    api.loadPresidioPending("CASE-A");
    req(p).answer(pending("jdoe"));
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: 1");
  });

  it("clicking the error badge recovers when the Anonymization settings failed to load too", async () => {
    const { p, api, badge } = load();
    (p.el("anonCategories") as unknown as { insertAdjacentHTML: () => void }).insertAdjacentHTML = () => {};
    api.initPresidio();
    api.loadAnonToggle("CASE-A");
    api.loadPresidioPending("CASE-A");
    const anon = () => p.requests.filter((r) => r.url.endsWith("/anon-control"));
    anon()[0].answer({}, false, 500);
    boom(req(p));
    await drainAll();
    expect(badge.textContent).toBe("⚠ Presidio: could not load");
    const queueReads = p.urls().filter((u) => u.includes("/presidio-pending")).length;
    badge.fire("click");
    // The click re-asks for the settings and the queue rather than doing nothing.
    expect(anon()).toHaveLength(2);
    expect(p.urls().filter((u) => u.includes("/presidio-pending")).length).toBe(queueReads + 1);
    anon()[1].answer({ enabled: true, categories: [], version: 1 });
    req(p).answer({ pending: [] });
    await drainAll();
    expect(badge.style.display).toBe("none");
    // Settings arrived, so the modal opened: it asks for the entity lists.
    expect(p.urls().some((u) => u.endsWith("/anon-entities"))).toBe(true);
  });

  it("the page loads the painter before the Presidio module and keeps a live region for it", () => {
    const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const painter = html.indexOf('src="/js/dashboard-presidio-badge.js"');
    expect(painter).toBeGreaterThan(-1);
    expect(painter).toBeLessThan(html.indexOf('src="/js/dashboard-presidio.js"'));
    expect(html).toMatch(/id="presidioPendingBadgeLive"[^>]*role="status"/);
  });
});
