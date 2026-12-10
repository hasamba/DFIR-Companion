import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3526 — the Anonymization settings read that runs when a case connects had no case-switch guard.
// Connect CASE-A (anonymization on), switch to CASE-B (off) at once, and let CASE-A's answer arrive
// last: the header toggle said "Anon: on" for CASE-B. Now every settings read is newest-wins and
// dropped once the analyst has left its case; a case switch or cancel clears the toggle to "Anon: …"
// until the case on screen answers. Synthetic case ids and settings only.

type Fn = (...a: unknown[]) => unknown;
type Api = Record<string, Fn>;
type Page = ReturnType<typeof fakePage>;

function load() {
  const p = fakePage("CASE-A");
  const api = loadDashboardModule<Api>(
    "dashboard-presidio.js",
    ["dashboard-escape.js", "dashboard-values.js", "dashboard-anon-patterns.js", "dashboard-anon-rebase.js"],
    p.globals,
  );
  // The modal appends the Presidio category row this way; the fake page has no such method.
  (p.el("anonCategories") as unknown as { insertAdjacentHTML: () => void }).insertAdjacentHTML = () => {};
  const toggle = () => p.el("anonToggle").textContent;
  const status = () => p.el("status").textContent;
  return { p, api, toggle, status };
}
const reads = (p: Page, caseId?: string): Pending[] =>
  p.requests.filter(
    (r) => r.url.endsWith("/anon-control") && !r.init?.method && (!caseId || r.url.includes(`/${caseId}/`)),
  );
const ON = (version = "va1") => ({ enabled: true, categories: {}, version });
const OFF = (version = "vb1") => ({ enabled: false, categories: {}, version });

describe("Anon toggle: a settings answer for a case left is dropped (#3526)", () => {
  it("A answers LAST after a switch to B: the toggle shows B's setting", async () => {
    const { p, api, toggle } = load();
    api.loadAnonToggle("CASE-A");
    p.open("CASE-B");
    api.loadAnonToggle("CASE-B");
    reads(p, "CASE-B")[0].answer(OFF());
    await drainAll();
    expect(toggle()).toBe("Anon: off");
    reads(p, "CASE-A")[0].answer(ON());
    await drainAll();
    expect(toggle()).toBe("Anon: off");
  });

  it("A answers FIRST while B is pending: the toggle stays pending, then shows B", async () => {
    const { p, api, toggle } = load();
    api.loadAnonToggle("CASE-A");
    p.open("CASE-B");
    api.loadAnonToggle("CASE-B");
    reads(p, "CASE-A")[0].answer(ON());
    await drainAll();
    expect(toggle()).toBe("Anon: …");
    reads(p, "CASE-B")[0].answer(OFF());
    await drainAll();
    expect(toggle()).toBe("Anon: off");
  });

  it("a switch clears the previous case's setting until the new case answers", async () => {
    const { p, api, toggle } = load();
    api.loadAnonToggle("CASE-A");
    reads(p)[0].answer(ON());
    await drainAll();
    expect(toggle()).toBe("Anon: on");
    p.open("CASE-B");
    expect(toggle()).toBe("Anon: …");
  });

  it("reopening the case already on screen does not clear its setting", async () => {
    const { p, api, toggle } = load();
    api.loadAnonToggle("CASE-A");
    reads(p)[0].answer(ON());
    await drainAll();
    p.open("CASE-A");
    expect(toggle()).toBe("Anon: on");
  });

  it("a cancelled load drops the late answer and leaves the toggle pending", async () => {
    const { p, api, toggle } = load();
    api.loadAnonToggle("CASE-A");
    p.cancel();
    reads(p)[0].answer(ON());
    await drainAll();
    expect(toggle()).toBe("Anon: …");
  });

  it("a failed read for a case left paints no 'Anon: ?' and leaves the status line alone", async () => {
    const { p, api, toggle, status } = load();
    api.loadAnonToggle("CASE-A");
    p.open("CASE-B");
    api.loadAnonToggle("CASE-B");
    reads(p, "CASE-B")[0].answer(OFF());
    await drainAll();
    p.el("status").textContent = "connected";
    reads(p, "CASE-A")[0].answer({}, false, 503);
    await drainAll();
    expect(toggle()).toBe("Anon: off");
    expect(status()).toBe("connected");
  });

  it("two reads for the same case: the newest wins whichever answers last", async () => {
    for (const olderLast of [true, false]) {
      const { p, api, toggle } = load();
      api.loadAnonToggle("CASE-A");
      api.loadAnonToggle("CASE-A");
      const [older, newer] = reads(p);
      if (olderLast) {
        newer.answer(OFF("v2"));
        await drainAll();
        older.answer(ON("v1"));
      } else {
        older.answer(ON("v1"));
        await drainAll();
        newer.answer(OFF("v2"));
      }
      await drainAll();
      expect(toggle()).toBe("Anon: off");
    }
  });

  it("the badge-click retry still opens Anonymization when a later read for the same case supersedes it", async () => {
    const { p, api } = load();
    let opened = 0;
    api.loadAnonToggle("CASE-A", () => opened++);
    api.loadAnonToggle("CASE-A"); // the connect read, queued behind the click
    reads(p)[1].answer(ON());
    await drainAll();
    expect(opened).toBe(1);
    reads(p)[0].answer(ON());
    await drainAll();
    expect(opened).toBe(1);
  });

  it("the badge-click retry does not open Anonymization for a case the analyst has left", async () => {
    const { p, api } = load();
    let opened = 0;
    api.loadAnonToggle("CASE-A", () => opened++);
    p.open("CASE-B");
    reads(p, "CASE-A")[0].answer(ON());
    api.loadAnonToggle("CASE-B");
    reads(p, "CASE-B")[0].answer(OFF());
    await drainAll();
    expect(opened).toBe(0);
  });
});

describe("Anon toggle: the Save path (#3526)", () => {
  async function openModal(t: ReturnType<typeof load>) {
    const { p, api } = t;
    api.loadAnonToggle("CASE-A");
    reads(p)[0].answer(OFF("v1"));
    await drainAll();
    api.openAnonModal();
    reads(p)[1].answer(OFF("v1"));
    p.requests
      .find((r) => r.url.endsWith("/anon-entities"))!
      .answer({ hosts: [], accounts: [], custom: [], customVersion: 1, suppressed: [] });
    await drainAll();
  }
  const posts = (p: Page, path: string) =>
    p.requests.filter((r) => r.url.endsWith(path) && r.init?.method === "POST");

  it("an older settings read landing after a Save does not repaint the pre-save setting", async () => {
    const t = load();
    const { p, api, toggle } = t;
    await openModal(t);
    api.loadAnonToggle("CASE-A"); // in flight before the save
    p.el("anonEnabled").checked = true;
    api.saveAnon();
    posts(p, "/anon-entities")[0].answer({ custom: [], customVersion: 2 });
    await drainAll();
    posts(p, "/anon-control")[0].answer(ON("v2"));
    await drainAll();
    expect(toggle()).toBe("Anon: on");
    reads(p).at(-1)!.answer(OFF("v1"));
    await drainAll();
    expect(toggle()).toBe("Anon: on");
  });

  it("a Save from a previous visit to the same case (A → B → A) stops before the settings POST", async () => {
    const t = load();
    const { p, api, toggle } = t;
    await openModal(t);
    p.el("anonEnabled").checked = true;
    api.saveAnon();
    p.open("CASE-B");
    p.open("CASE-A");
    posts(p, "/anon-entities")[0].answer({ custom: [], customVersion: 2 });
    await drainAll();
    expect(posts(p, "/anon-control")).toHaveLength(0);
    expect(toggle()).toBe("Anon: …");
  });

  it("a Save answer from a previous visit to the same case does not repaint the new visit", async () => {
    const t = load();
    const { p, api, toggle } = t;
    await openModal(t);
    p.el("anonEnabled").checked = true;
    api.saveAnon();
    posts(p, "/anon-entities")[0].answer({ custom: [], customVersion: 2 });
    await drainAll();
    p.cancel();
    p.open("CASE-A");
    api.loadAnonToggle("CASE-A");
    posts(p, "/anon-control")[0].answer(ON("v2"));
    await drainAll();
    expect(toggle()).toBe("Anon: …");
    reads(p).at(-1)!.answer(OFF("v3"));
    await drainAll();
    expect(toggle()).toBe("Anon: off");
  });

  it("a header refresh while the modal is open does not let Save send old fields with the newer version", async () => {
    const t = load();
    const { p, api, toggle } = t;
    await openModal(t); // fields filled from v1 (off)
    api.loadAnonToggle("CASE-A"); // e.g. after "Continue without Presidio"
    reads(p).at(-1)!.answer(ON("v2")); // another window turned masking on
    await drainAll();
    expect(toggle()).toBe("Anon: on");
    api.saveAnon();
    posts(p, "/anon-entities")[0].answer({ custom: [], customVersion: 2 });
    await drainAll();
    const body = JSON.parse(posts(p, "/anon-control")[0].init!.body!);
    expect(body.version).toBe("v1"); // the server refuses it as stale instead of undoing the newer setting
  });
});
