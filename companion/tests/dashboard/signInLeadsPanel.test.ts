// #4386: the "Unusual Sign-ins" panel. Every value is from the evidence and escaped; the three empty
// states differ; "Add to timeline" posts one Low manual event and nothing else is written.
import { describe, expect, it } from "vitest";
import { DASHBOARD_SECTION_IDS, BUILT_IN_DASHBOARD_VIEWS } from "../../src/analysis/dashboardViews.js";
import { STATIC_ASSETS } from "../../src/http/staticAssets.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { dashboardClientSource } from "../helpers/dashboardModule.js";

interface Api {
  loadSigninLeads(caseId: string): void;
}
const HOSTILE = '"><img src=x onerror=alert(1)><script>alert(1)</script>';
// Every stubbed answer is an already-resolved promise: one macrotask drains the whole chain.
const settle = () => new Promise((r) => setTimeout(r, 0));

async function open(report: object, postStatus = 201) {
  const el = { innerHTML: "", onclick: null as null | ((e: unknown) => void) };
  const posts: { url: string; body: Record<string, unknown> }[] = [];
  const other = { value: "c1", innerHTML: "", style: {}, textContent: "" };
  const api = loadDashboardModule<Api>("dashboard-signin-leads.js", ["dashboard-escape.js"], {
    document: { getElementById: (id: string) => (id === "signinLeads" ? el : other) },
    fetch: (url: string, init?: { body: string }) => {
      if (init) posts.push({ url, body: JSON.parse(init.body) as Record<string, unknown> });
      const status = init ? postStatus : 200;
      return Promise.resolve({ ok: status < 300, status, json: () => Promise.resolve(report) });
    },
  });
  api.loadSigninLeads("c1");
  await settle();
  return { el, posts };
}

const side = (over: object = {}) => ({
  time: "2026-12-06T10:00:00.000Z",
  ip: "203.0.113.20",
  provider: "entra",
  country: "Germany",
  city: "Berlin",
  asn: "AS64497",
  placeFrom: "log",
  ...over,
});
const report = (over: object = {}) => ({
  leads: [],
  omitted: 0,
  people: 1,
  peopleWithShortHistory: 0,
  cappedPeople: 0,
  signIns: 7,
  withoutCountry: 0,
  hiddenTrusted: 0,
  notChecked: 0,
  ...over,
});
const lead = (over: object = {}) => ({
  kind: "new-country",
  account: "alice@acme.example",
  reasons: ["First sign-in from Germany for this person."],
  current: side(),
  previous: side({ time: "2026-12-06T09:00:00.000Z", ip: "192.0.2.10", city: "New York" }),
  gapMinutes: 60,
  history: { signIns: 6, days: 5 },
  repeats: 1,
  ...over,
});

describe("Unusual Sign-ins panel (#4386)", () => {
  it("shows both sign-ins, the reason, the history and the caution", async () => {
    const { el } = await open(report({ leads: [lead()] }));
    for (const text of [
      "alice@acme.example",
      "First sign-in from Germany for this person.",
      "Earlier history: 6 successful sign-ins over 5 days.",
      "192.0.2.10",
      "203.0.113.20",
      "New York",
      "Berlin",
      "60 minutes",
      "These are leads, not findings.",
      "Not read: generic SIEM or Elastic exports",
    ])
      expect(el.innerHTML).toContain(text);
  });

  it("escapes hostile values", async () => {
    const hostile = lead({
      account: HOSTILE,
      reasons: [HOSTILE],
      current: side({ city: HOSTILE, namedLocation: HOSTILE, app: HOSTILE, ip: HOSTILE, asOrg: HOSTILE }),
    });
    const { el } = await open(report({ leads: [hostile] }));
    expect(el.innerHTML).not.toContain("<script>");
    expect(el.innerHTML).not.toContain("<img");
    expect(el.innerHTML).toContain("&lt;script&gt;");
  });

  it("tells the empty states apart", async () => {
    expect((await open(report({ signIns: 0, people: 0 }))).el.innerHTML).toContain(
      "import the sign-in logs again",
    );
    expect((await open(report({ peopleWithShortHistory: 1 }))).el.innerHTML).toContain("Not enough history");
    expect((await open(report())).el.innerHTML).toContain("No unusual sign-ins");
  });

  it("adds one Low manual event for the pressed lead", async () => {
    const { el, posts } = await open(report({ leads: [lead()] }));
    const button = { getAttribute: () => "0", disabled: false, textContent: "" };
    el.onclick!({ target: { closest: () => button } });
    await settle();
    el.onclick!({ target: { closest: () => button } });
    await settle();
    expect(posts).toHaveLength(1);
    expect(posts[0].url).toBe("/cases/c1/events");
    expect(posts[0].body).toMatchObject({
      severity: "Low",
      asset: "alice@acme.example",
      timestamp: "2026-12-06T10:00:00.000Z",
    });
    expect(posts[0].body.description).toContain("First sign-in from Germany");
  });

  it("says when the case refuses the event, and lets the analyst try again", async () => {
    const { el, posts } = await open(report({ leads: [lead()] }), 409);
    const button = { getAttribute: () => "0", disabled: false, textContent: "" };
    el.onclick!({ target: { closest: () => button } });
    await settle();
    expect(button.textContent).toContain("Not added: HTTP 409");
    expect(button.disabled).toBe(false);
    el.onclick!({ target: { closest: () => button } });
    await settle();
    expect(posts).toHaveLength(2);
  });

  it("is a section of the page, the built-in views and the static files", () => {
    expect(DASHBOARD_SECTION_IDS).toContain("sec-signin-leads");
    expect(STATIC_ASSETS["/js/dashboard-signin-leads.js"]).toContain("javascript");
    const withGraph = BUILT_IN_DASHBOARD_VIEWS.filter((v) => v.sections.includes("sec-login-graph"));
    expect(withGraph.every((v) => v.sections.includes("sec-signin-leads"))).toBe(true);
    const page = dashboardClientSource();
    expect(page).toContain('<section id="sec-signin-leads"');
    expect(page).toContain('{ id: "sec-signin-leads"');
  });
});
