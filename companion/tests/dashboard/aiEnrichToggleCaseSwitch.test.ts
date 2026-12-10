import { describe, expect, it } from "vitest";
import { drainAll, fakePage, type Pending } from "../helpers/caseSwitchPage.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3534 — the header "AI: ON/OFF" and enrichment toggles were read when a case connects with no
// case-switch guard (the same race #3526 fixed for the Anon toggle). Connect CASE-A (AI on), switch
// to CASE-B (AI off) at once, and let CASE-A's answer arrive last: the toggle said "AI: ON" for
// CASE-B. Now every read is newest-wins and dropped once its case is left, a switch or cancel clears
// the toggle to "…", and the toggle/save path is tied to the case visit. Synthetic ids and settings.

type Fn = (...a: unknown[]) => unknown;
type Page = ReturnType<typeof fakePage>;
const reads = (p: Page, path: string, caseId?: string): Pending[] =>
  p.requests.filter(
    (r) => r.url.endsWith(path) && !r.init?.method && (!caseId || r.url.includes(`/${caseId}/`)),
  );
const posts = (p: Page, path: string): Pending[] =>
  p.requests.filter((r) => r.url.endsWith(path) && r.init?.method === "POST");

// ── AI toggle ──────────────────────────────────────────────────────────────────────────────────
function loadAi() {
  const p = fakePage("CASE-A");
  const api = loadDashboardModule<{ loadAiToggle: Fn; toggleAi: Fn; aiEnabled: boolean }>(
    "dashboard-ai-toggle.js",
    [],
    { ...p.globals, aiEnabled: false },
  );
  const toggle = () => p.el("aiToggle").textContent;
  const status = () => p.el("status").textContent;
  const aiReads = (caseId?: string) => reads(p, "/ai-control", caseId);
  const aiPosts = () => posts(p, "/ai-control");
  return { p, api, toggle, status, aiReads, aiPosts };
}

describe("AI toggle: an answer for a case left is dropped (#3534)", () => {
  it("A answers LAST after a switch to B: the toggle shows B's setting", async () => {
    const { p, api, toggle, aiReads } = loadAi();
    api.loadAiToggle("CASE-A");
    p.open("CASE-B");
    api.loadAiToggle("CASE-B");
    aiReads("CASE-B")[0].answer({ enabled: false });
    await drainAll();
    expect(toggle()).toBe("AI: OFF");
    aiReads("CASE-A")[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: OFF");
    expect(api.aiEnabled).toBe(false);
  });

  it("A answers FIRST while B is pending: the toggle stays pending, then shows B", async () => {
    const { p, api, toggle, aiReads } = loadAi();
    api.loadAiToggle("CASE-A");
    p.open("CASE-B");
    api.loadAiToggle("CASE-B");
    aiReads("CASE-A")[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: …");
    aiReads("CASE-B")[0].answer({ enabled: false });
    await drainAll();
    expect(toggle()).toBe("AI: OFF");
  });

  it("a switch clears the previous case's setting; reopening the same case keeps it", async () => {
    const { p, api, toggle, aiReads } = loadAi();
    api.loadAiToggle("CASE-A");
    aiReads()[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: ON");
    p.open("CASE-A");
    expect(toggle()).toBe("AI: ON");
    p.open("CASE-B");
    expect(toggle()).toBe("AI: …");
    expect(api.aiEnabled).toBe(false);
  });

  it("a cancelled load drops the late answer and leaves the toggle pending", async () => {
    const { p, api, toggle, aiReads } = loadAi();
    api.loadAiToggle("CASE-A");
    p.cancel();
    aiReads()[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: …");
  });

  it("a failed read for a case left paints no 'AI: ?' and leaves the status line alone", async () => {
    const { p, api, toggle, status, aiReads } = loadAi();
    api.loadAiToggle("CASE-A");
    p.open("CASE-B");
    api.loadAiToggle("CASE-B");
    aiReads("CASE-B")[0].answer({ enabled: false });
    await drainAll();
    p.el("status").textContent = "connected";
    aiReads("CASE-A")[0].answer({}, false, 503);
    await drainAll();
    expect(toggle()).toBe("AI: OFF");
    expect(status()).toBe("connected");
  });

  it("two reads for the same case: the newest wins whichever answers last", async () => {
    for (const olderLast of [true, false]) {
      const { api, toggle, aiReads } = loadAi();
      api.loadAiToggle("CASE-A");
      api.loadAiToggle("CASE-A");
      const [older, newer] = aiReads();
      if (olderLast) {
        newer.answer({ enabled: false });
        await drainAll();
        older.answer({ enabled: true });
      } else {
        older.answer({ enabled: true });
        await drainAll();
        newer.answer({ enabled: false });
      }
      await drainAll();
      expect(toggle()).toBe("AI: OFF");
    }
  });

  it("a later good answer clears the 'endpoint missing' tip a failed read left", async () => {
    const { p, api, toggle, aiReads } = loadAi();
    api.loadAiToggle("CASE-A");
    aiReads()[0].fail();
    await drainAll();
    expect(toggle()).toBe("AI: ?");
    api.loadAiToggle("CASE-A");
    aiReads()[1].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: ON");
    expect(p.el("aiToggle").dataset.tip).not.toMatch(/missing/);
  });
});

describe("AI toggle: the toggle path (#3534)", () => {
  async function loaded(enabled = false) {
    const t = loadAi();
    t.api.loadAiToggle("CASE-A");
    t.aiReads()[0].answer({ enabled });
    await drainAll();
    return t;
  }

  it("a click while the case's setting is still loading sends no POST and re-reads instead", async () => {
    const { p, api, aiReads, aiPosts } = loadAi();
    api.loadAiToggle("CASE-A");
    p.open("CASE-B");
    api.toggleAi();
    expect(aiPosts()).toHaveLength(0);
    expect(aiReads("CASE-B").length).toBeGreaterThan(0);
  });

  it("after a failed read ('AI: ?') a click does not POST from the cached value", async () => {
    const { api, aiReads, aiPosts } = await loaded(true);
    api.loadAiToggle("CASE-A");
    aiReads()[1].fail();
    await drainAll();
    api.toggleAi();
    expect(aiPosts()).toHaveLength(0);
  });

  it("a second click while the first POST is in flight sends nothing", async () => {
    const { api, aiPosts } = await loaded(false);
    api.toggleAi();
    api.toggleAi();
    expect(aiPosts()).toHaveLength(1);
    expect(JSON.parse(aiPosts()[0].init!.body!)).toEqual({ enabled: true });
    expect(aiPosts()[0].url).toContain("/CASE-A/");
  });

  it("a read sent before the toggle cannot restore the old value after the toggle answers", async () => {
    const { api, toggle, aiReads, aiPosts } = await loaded(false);
    api.loadAiToggle("CASE-A"); // in flight before the click
    api.toggleAi();
    aiPosts()[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: ON");
    aiReads().at(-1)!.answer({ enabled: false });
    await drainAll();
    expect(toggle()).toBe("AI: ON");
  });

  it("a toggle answer for a case left does not repaint the case on screen or its status line", async () => {
    const { p, api, toggle, status, aiReads, aiPosts } = await loaded(false);
    api.toggleAi();
    p.open("CASE-B");
    api.loadAiToggle("CASE-B");
    aiReads("CASE-B")[0].answer({ enabled: false });
    await drainAll();
    p.el("status").textContent = "connected";
    aiPosts()[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: OFF");
    expect(status()).toBe("connected");
  });

  it("A → B → A: the old visit's toggle answer does not repaint; it triggers a fresh read instead", async () => {
    const { p, api, toggle, aiReads, aiPosts } = await loaded(false);
    api.toggleAi();
    p.open("CASE-B");
    p.open("CASE-A");
    api.loadAiToggle("CASE-A");
    const before = aiReads("CASE-A").length;
    aiReads("CASE-A").at(-1)!.answer({ enabled: false }); // read before the POST committed
    await drainAll();
    aiPosts()[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: …");
    expect(aiReads("CASE-A").length).toBe(before + 1);
    aiReads("CASE-A").at(-1)!.answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: ON");
  });
  it("A → B → A with writes pending for A and B: A cannot send a second change", async () => {
    const { p, api, aiReads, aiPosts } = await loaded(false);
    api.toggleAi(); // A's change, pending
    p.open("CASE-B");
    api.loadAiToggle("CASE-B");
    aiReads("CASE-B")[0].answer({ enabled: false });
    await drainAll();
    api.toggleAi(); // B's change, pending
    aiPosts()[1].answer({ enabled: true });
    await drainAll();
    p.open("CASE-A");
    api.loadAiToggle("CASE-A");
    aiReads("CASE-A").at(-1)!.answer({ enabled: false });
    await drainAll();
    api.toggleAi();
    expect(aiPosts().filter((r) => r.url.includes("/CASE-A/"))).toHaveLength(1);
  });

  it("a click between a stale change's answer and its reconciling read sends nothing", async () => {
    const { p, api, toggle, aiReads, aiPosts } = await loaded(false);
    api.toggleAi();
    p.open("CASE-B");
    p.open("CASE-A");
    api.loadAiToggle("CASE-A");
    aiReads("CASE-A").at(-1)!.answer({ enabled: false });
    await drainAll();
    aiPosts()[0].answer({ enabled: true });
    await drainAll();
    expect(toggle()).toBe("AI: …");
    api.toggleAi();
    expect(aiPosts()).toHaveLength(1);
  });
});

// ── Enrichment toggle ──────────────────────────────────────────────────────────────────────────
interface Cb {
  value: string;
  getAttribute: (n: string) => string;
}
function loadEnrich() {
  const p = fakePage("CASE-A");
  const checked: Cb[] = [];
  const doc = p.globals.document as Record<string, unknown>;
  const globals = {
    ...p.globals,
    document: {
      ...doc,
      querySelectorAll: (sel: string) => (sel === ".enrich-cb:checked" ? [...checked] : []),
    },
    confirm: () => true,
    CSS: { escape: (s: string) => s },
  };
  const api = loadDashboardModule<{ loadEnrichToggle: Fn; openEnrichModal: Fn; saveEnrich: Fn }>(
    "dashboard-enrichment.js",
    ["dashboard-escape.js"],
    globals,
  );
  const overlayClasses = new Set<string>();
  p.el("enrichOverlay").classList = {
    add: (c?: string) => void (c && overlayClasses.add(c)),
    remove: (c?: string) => void (c && overlayClasses.delete(c)),
    toggle: () => {},
    contains: (c?: string) => !!c && overlayClasses.has(c),
  };
  const toggle = () => p.el("enrichToggle").textContent;
  const status = () => p.el("status").textContent;
  const isOpen = () => overlayClasses.has("open");
  const check = (...names: string[]) => {
    checked.length = 0;
    names.forEach((n) => checked.push({ value: n, getAttribute: () => "local" }));
  };
  const enReads = (caseId?: string) => reads(p, "/enrich-control", caseId);
  const enPosts = () => posts(p, "/enrich-control");
  return { p, api, toggle, status, isOpen, check, enReads, enPosts };
}
const PROV = (on: boolean) => ({
  anyConfigured: true,
  providers: [{ name: "misp", scope: "local", enabled: on, configured: true }],
});

describe("Enrichment toggle: an answer for a case left is dropped (#3534)", () => {
  it("A answers LAST after a switch to B: the toggle shows B's setting", async () => {
    const { p, api, toggle, enReads } = loadEnrich();
    api.loadEnrichToggle("CASE-A");
    p.open("CASE-B");
    api.loadEnrichToggle("CASE-B");
    enReads("CASE-B")[0].answer(PROV(false));
    await drainAll();
    expect(toggle()).toBe("Enrich: off");
    enReads("CASE-A")[0].answer(PROV(true));
    await drainAll();
    expect(toggle()).toBe("Enrich: off");
  });

  it("A answers FIRST while B is pending: the toggle stays pending, then shows B", async () => {
    const { p, api, toggle, enReads } = loadEnrich();
    api.loadEnrichToggle("CASE-A");
    p.open("CASE-B");
    api.loadEnrichToggle("CASE-B");
    enReads("CASE-A")[0].answer(PROV(true));
    await drainAll();
    expect(toggle()).toBe("Enrich: …");
    enReads("CASE-B")[0].answer(PROV(false));
    await drainAll();
    expect(toggle()).toBe("Enrich: off");
  });

  it("a switch clears the previous case's setting; reopening the same case keeps it", async () => {
    const { p, api, toggle, enReads } = loadEnrich();
    api.loadEnrichToggle("CASE-A");
    enReads()[0].answer(PROV(true));
    await drainAll();
    expect(toggle()).toBe("Enrich: 1 on");
    p.open("CASE-A");
    expect(toggle()).toBe("Enrich: 1 on");
    p.open("CASE-B");
    expect(toggle()).toBe("Enrich: …");
  });

  it("a cancelled load drops the late answer and leaves the toggle pending", async () => {
    const { p, api, toggle, enReads } = loadEnrich();
    api.loadEnrichToggle("CASE-A");
    p.cancel();
    enReads()[0].answer(PROV(true));
    await drainAll();
    expect(toggle()).toBe("Enrich: …");
  });

  it("a failed read for a case left paints no 'Enrich: n/a'", async () => {
    const { p, api, toggle, enReads } = loadEnrich();
    api.loadEnrichToggle("CASE-A");
    p.open("CASE-B");
    api.loadEnrichToggle("CASE-B");
    enReads("CASE-B")[0].answer(PROV(true));
    await drainAll();
    enReads("CASE-A")[0].fail();
    await drainAll();
    expect(toggle()).toBe("Enrich: 1 on");
  });

  it("two reads for the same case: the newest wins whichever answers last", async () => {
    for (const olderLast of [true, false]) {
      const { api, toggle, enReads } = loadEnrich();
      api.loadEnrichToggle("CASE-A");
      api.loadEnrichToggle("CASE-A");
      const [older, newer] = enReads();
      if (olderLast) {
        newer.answer(PROV(false));
        await drainAll();
        older.answer(PROV(true));
      } else {
        older.answer(PROV(true));
        await drainAll();
        newer.answer(PROV(false));
      }
      await drainAll();
      expect(toggle()).toBe("Enrich: off");
    }
  });
});

describe("Enrichment toggle: the Save path (#3534)", () => {
  async function opened() {
    const t = loadEnrich();
    t.api.loadEnrichToggle("CASE-A");
    t.enReads()[0].answer(PROV(false));
    await drainAll();
    t.api.openEnrichModal();
    expect(t.isOpen()).toBe(true);
    return t;
  }

  it("a case switch closes the enrichment window, and Save then sends nothing", async () => {
    const { p, api, isOpen, check, enPosts } = await opened();
    check("misp");
    p.open("CASE-B");
    expect(isOpen()).toBe(false);
    api.saveEnrich();
    expect(enPosts()).toHaveLength(0);
  });

  it("Save without an open window sends nothing", async () => {
    const t = loadEnrich();
    t.api.loadEnrichToggle("CASE-A");
    t.enReads()[0].answer(PROV(false));
    await drainAll();
    t.check("misp");
    t.api.saveEnrich();
    expect(t.enPosts()).toHaveLength(0);
  });

  it("a second Save while the first is in flight sends nothing", async () => {
    const { api, check, enPosts } = await opened();
    check("misp");
    api.saveEnrich();
    api.saveEnrich();
    expect(enPosts()).toHaveLength(1);
    expect(enPosts()[0].url).toContain("/CASE-A/");
    expect(JSON.parse(enPosts()[0].init!.body!)).toEqual({ providers: ["misp"] });
  });

  it("a read sent before the Save cannot restore the old setting after the Save answers", async () => {
    const { api, toggle, check, enReads, enPosts } = await opened();
    api.loadEnrichToggle("CASE-A"); // in flight before the save
    check("misp");
    api.saveEnrich();
    enPosts()[0].answer({ providers: ["misp"] });
    await drainAll();
    expect(toggle()).toBe("Enrich: 1 on");
    enReads().at(-1)!.answer(PROV(false));
    await drainAll();
    expect(toggle()).toBe("Enrich: 1 on");
  });

  it("a Save answer for a case left does not repaint the case on screen or its status line", async () => {
    const { p, api, toggle, status, check, enReads, enPosts } = await opened();
    check("misp");
    api.saveEnrich();
    p.open("CASE-B");
    api.loadEnrichToggle("CASE-B");
    enReads("CASE-B")[0].answer(PROV(false));
    await drainAll();
    p.el("status").textContent = "connected";
    enPosts()[0].answer({ providers: ["misp"] });
    await drainAll();
    expect(toggle()).toBe("Enrich: off");
    expect(status()).toBe("connected");
  });

  it("a Save answer from an earlier opening of the window does not close the window reopened since", async () => {
    const { p, api, isOpen, check, enPosts } = await opened();
    check("misp");
    api.saveEnrich();
    p.open("CASE-B");
    p.open("CASE-A");
    api.loadEnrichToggle("CASE-A");
    reads(p, "/enrich-control", "CASE-A").at(-1)!.answer(PROV(false));
    await drainAll();
    api.openEnrichModal();
    expect(isOpen()).toBe(true);
    enPosts()[0].fail();
    await drainAll();
    expect(isOpen()).toBe(true);
    expect(p.el("enrichMsg").textContent).toBe("");
  });

  it("A → B → A: the old visit's Save answer triggers a fresh read instead of repainting", async () => {
    const { p, api, toggle, check, enReads, enPosts } = await opened();
    check("misp");
    api.saveEnrich();
    p.open("CASE-B");
    p.open("CASE-A");
    api.loadEnrichToggle("CASE-A");
    enReads("CASE-A").at(-1)!.answer(PROV(false));
    await drainAll();
    const before = enReads("CASE-A").length;
    enPosts()[0].answer({ providers: ["misp"] });
    await drainAll();
    expect(toggle()).toBe("Enrich: …");
    expect(enReads("CASE-A").length).toBe(before + 1);
    enReads("CASE-A").at(-1)!.answer(PROV(true));
    await drainAll();
    expect(toggle()).toBe("Enrich: 1 on");
  });

  it("A → B → A with Saves pending for A and B: A cannot send a second provider list", async () => {
    const { p, api, check, enReads, enPosts } = await opened();
    check("misp");
    api.saveEnrich(); // A's Save, pending
    p.open("CASE-B");
    api.loadEnrichToggle("CASE-B");
    enReads("CASE-B")[0].answer(PROV(false));
    await drainAll();
    api.openEnrichModal();
    api.saveEnrich(); // B's Save
    enPosts()[1].answer({ providers: ["misp"] });
    await drainAll();
    p.open("CASE-A");
    api.loadEnrichToggle("CASE-A");
    enReads("CASE-A").at(-1)!.answer(PROV(false));
    await drainAll();
    api.openEnrichModal();
    check();
    api.saveEnrich();
    expect(enPosts().filter((r) => r.url.includes("/CASE-A/"))).toHaveLength(1);
  });

  it("a Save between a stale Save's answer and its reconciling read sends nothing", async () => {
    const { p, api, toggle, check, enReads, enPosts } = await opened();
    check("misp");
    api.saveEnrich();
    p.open("CASE-B");
    p.open("CASE-A");
    api.loadEnrichToggle("CASE-A");
    enReads("CASE-A").at(-1)!.answer(PROV(false));
    await drainAll();
    api.openEnrichModal();
    enPosts()[0].answer({ providers: ["misp"] });
    await drainAll();
    expect(toggle()).toBe("Enrich: …");
    api.saveEnrich();
    expect(enPosts()).toHaveLength(1);
  });
});
