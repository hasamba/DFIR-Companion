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
interface Extra {
  status?: number;
  /** The timeline the dashboard already holds, and what a search of the server's finds. */
  loaded?: unknown[];
  stored?: unknown[];
}
const settle = () => new Promise((r) => setTimeout(r, 0));

async function open(report: object, postStatus = 201, extra: Extra = {}) {
  const el = { innerHTML: "", onclick: null as null | ((e: unknown) => void) };
  const posts: { url: string; body: Record<string, unknown> }[] = [];
  const timers: number[] = [];
  const other = { value: "c1", innerHTML: "", style: {}, textContent: "" };
  const error = { innerHTML: "", style: {} };
  const api = loadDashboardModule<Api>(
    "dashboard-signin-leads.js",
    ["dashboard-escape.js", "dashboard-load-error.js"],
    {
      document: {
        getElementById: (id: string) =>
          id === "signinLeads" ? el : id === "signinLeadsLoadErr" ? error : other,
      },
      setTimeout: (_run: () => void, ms: number) => timers.push(ms),
      clearTimeout: () => {},
      DfirState: { lastState: () => ({ forensicTimeline: extra.loaded ?? [] }) },
      fetch: (url: string, init?: { body: string }) => {
        if (init) posts.push({ url, body: JSON.parse(init.body) as Record<string, unknown> });
        const search = url.includes("/state?");
        const status = init ? postStatus : search ? 200 : (extra.status ?? 200);
        // Unless a test says otherwise, the server holds what was posted to it.
        const held = extra.stored ?? (postStatus < 300 ? posts.map((p) => p.body) : []);
        const answer = search ? { forensicTimeline: held } : report;
        return Promise.resolve({ ok: status < 300, status, json: () => Promise.resolve(answer) });
      },
    },
  );
  api.loadSigninLeads("c1");
  await settle();
  return { el, posts, error, timers };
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
  coverage: { country: 1, network: 1, travel: 1 },
  withoutCoordinates: 0,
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
      "<b>New country</b>Germany",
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

  it("gives each person one table, with one row for each lead", async () => {
    const travel = lead({
      kind: "travel",
      reasons: ["Two sign-ins about 6,400 km apart in 60 minutes (about 6,400 km/h)."],
      repeats: 3,
    });
    const network = lead({
      account: "bob@acme.example",
      reasons: ["First sign-in from a new network (AS64497) for this person."],
    });
    const { el } = await open(report({ leads: [lead(), network, travel] }));
    expect(el.innerHTML.match(/<table/g)).toHaveLength(2);
    expect(el.innerHTML.match(/<tbody>.*?<\/tbody>/g)!.map((t) => t.split("<tr>").length - 1)).toEqual([
      2, 1,
    ]);
    for (const text of [
      "<b>Impossible travel</b>6,400 km, about 6,400 km/h",
      "<b>New network</b>AS64497",
      "Seen 3 times.",
    ])
      expect(el.innerHTML).toContain(text);
    // The button still names the lead of the report, not the row of the table.
    expect([...el.innerHTML.matchAll(/data-signin-lead="(\d)"/g)].map((m) => m[1])).toEqual(["0", "2", "1"]);
  });

  it("shows the history on the row when a person's leads differ, and an unknown reason whole", async () => {
    const same = (await open(report({ leads: [lead(), lead()] }))).el.innerHTML;
    expect(same.match(/Earlier history/g)).toHaveLength(1);
    const later = lead({ reasons: ["Some later rule."], history: { signIns: 9, days: 8 } });
    const html = (await open(report({ leads: [lead(), later] }))).el.innerHTML;
    expect(html).toContain("Earlier history: 6 successful sign-ins over 5 days.");
    expect(html).toContain("Earlier history: 9 successful sign-ins over 8 days.");
    expect(html).toContain("<b>Some later rule.</b>");
  });

  it("does not call a gap of some seconds zero", async () => {
    const html = (await open(report({ leads: [lead({ gapMinutes: 0 })] }))).el.innerHTML;
    expect(html).toContain("under 1 minute");
    expect(html).not.toContain("0 minutes<");
  });

  it("marks a GeoIP place, a trusted location, a background sign-in and a missing place", async () => {
    const marked = lead({
      previous: side({ placeFrom: "geoip", namedLocation: "Office", trusted: true }),
      current: side({ city: "", country: "", asn: "", interactive: false }),
    });
    const html = (await open(report({ leads: [marked] }))).el.innerHTML;
    for (const text of [
      "from a GeoIP lookup",
      "named location Office (trusted)",
      "background (non-interactive)",
      "No place recorded",
    ])
      expect(html).toContain(text);
    expect((await open(report({ leads: [lead({ previous: undefined })] }))).el.innerHTML).toContain(
      "none recorded",
    );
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
    const none = { country: 0, network: 0, travel: 0 };
    const short = await open(report({ peopleWithShortHistory: 1, coverage: none }));
    expect(short.el.innerHTML).toContain("Not enough history");
    expect((await open(report())).el.innerHTML).toContain("No unusual sign-ins");
  });

  it("adds one Low manual event for the pressed lead", async () => {
    const { el, posts } = await open(report({ leads: [lead()] }));
    const button = { getAttribute: () => "0", disabled: false, textContent: "" };
    el.onclick!({ target: { closest: () => button } });
    await settle();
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

  it("does not call a partly checked case clear", async () => {
    const cut = (await open(report({ notChecked: 12 }))).el.innerHTML;
    expect(cut).not.toContain("No unusual sign-ins");
    expect(cut).toContain("No leads in what could be checked.");
    expect(cut).toContain("The newest 12 sign-ins were not checked.");
    const addresses = report({
      people: 3,
      coverage: { country: 0, network: 3, travel: 0 },
      withoutCountry: 7,
      withoutCoordinates: 7,
    });
    const html = (await open(addresses)).el.innerHTML;
    expect(html).not.toContain("No unusual sign-ins");
    for (const text of [
      "of 3 people",
      "new country 0 of 3 people, new network 3 of 3, travel 0 of 3",
      "7 sign-ins have no country.",
      "7 interactive sign-ins have no coordinates.",
    ])
      expect(html).toContain(text);
  });

  it("says the case is changing, with a retry", async () => {
    const { el, error, timers } = await open({ error: "x", changing: true }, 201, { status: 503 });
    expect(el.innerHTML).toBe("");
    expect(error.innerHTML).toContain("the case is changing, try again");
    expect(error.innerHTML).toContain("Retry");
    expect(timers).toEqual([5000]); // and it tries again by itself
  });

  const press = async (el: { onclick: null | ((e: unknown) => void) }) => {
    const button = { getAttribute: () => "0", disabled: false, textContent: "" };
    el.onclick!({ target: { closest: () => button } });
    await settle();
    await settle();
    return button;
  };
  const manualEvent = async () => {
    const first = await open(report({ leads: [lead()] }));
    await press(first.el);
    return { ...first.posts[0].body, sources: ["manual"] };
  };

  it("shows a lead whose event is in the loaded timeline as added", async () => {
    const event = await manualEvent();
    const { el } = await open(report({ leads: [lead()] }), 201, { loaded: [event], stored: [event] });
    expect(el.innerHTML).toContain("Added to timeline");
  });

  it("does not add twice an event only the server still holds, and adds again once it is deleted", async () => {
    const event = await manualEvent();
    const held = await open(report({ leads: [lead()] }), 201, { stored: [event] });
    expect((await press(held.el)).textContent).toBe("Added to timeline");
    expect(held.posts).toHaveLength(0);
    const deleted = await open(report({ leads: [lead()] }), 201, { stored: [] });
    await press(deleted.el);
    expect(deleted.posts).toHaveLength(1);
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

  it("reloads after an import that adds no row, and once the case state has landed", () => {
    const connect = dashboardClientSource();
    expect(connect).toMatch(
      /"import_meta_changed"\) \{\s*loadImportMeta\(caseId\); scheduleSigninLeadsReload\(\);/,
    );
    expect(connect).toMatch(/render\(state\); scheduleSigninLeadsReload\(\);/);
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
