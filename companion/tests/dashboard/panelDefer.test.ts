// #2854: a heavy panel whose section the active view profile or the section-visibility settings
// hide is not fetched on case open and not re-derived on live pushes. Revealing the section loads
// it once, with the latest data; a case switch never lets a deferred load paint into another case,
// and a revealed panel never shows the previous case's content while its own load is on the way.
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { runPanelLoaders } from "../../../public/js/case-load-progress.js";

const JS = new URL("../../../public/js/", import.meta.url);
const read = (f: string) => readFileSync(new URL(f, JS), "utf8").replace(/\r\n/g, "\n");
const settle = () => new Promise((r) => setTimeout(r, 0));
const flushAll = async () => {
  for (let i = 0; i < 4; i++) await settle();
};

interface DeferApi {
  DfirPanelDefer: {
    skip(key: string, caseId: string): boolean;
    eagerOnly<T extends [string, ...unknown[]]>(entries: T[]): T[];
    flushRevealed(): void;
    reset(caseId?: string | null): void;
    panels(): Record<string, [string, string]>;
    maskOnly(): Record<string, [string]>;
    retiresBeforeSkip(): string[];
    actionLive(caseId: string): () => boolean;
  };
  loadHostRanking(caseId: string): void;
  loadActivityLog(caseId: string): void;
}

interface FakeEl {
  tagName: string;
  className: string;
  textContent: string;
  attrs: Record<string, string>;
  classList: { contains(c: string): boolean };
  setAttribute(k: string, v: string): void;
  remove(): void;
  insertAdjacentElement?(where: string, el: FakeEl): void;
  parent?: FakeSection;
}

interface FakeSection {
  id: string;
  dataset: Record<string, string>;
  innerHTML: string;
  children?: FakeEl[];
}

// A minimal element, enough for the in-flow mask message (#3463).
function fakeEl(tagName: string): FakeEl {
  const el: FakeEl = {
    tagName: tagName.toUpperCase(),
    className: "",
    textContent: "",
    attrs: {},
    classList: { contains: (c: string) => el.className.split(/\s+/).includes(c) },
    setAttribute: (k: string, v: string) => {
      el.attrs[k] = v;
    },
    remove: () => {
      const kids = el.parent?.children;
      if (kids && kids.includes(el)) kids.splice(kids.indexOf(el), 1);
    },
  };
  return el;
}
// Give a fake section a header the way the page draws one: <h2> first, then the panel body.
function withHeader(sec: FakeSection): FakeEl {
  const h2 = fakeEl("h2");
  const body = fakeEl("div");
  h2.parent = sec;
  body.parent = sec;
  h2.insertAdjacentElement = (where: string, el: FakeEl) => {
    if (where !== "afterend") throw new Error(where);
    const kids = sec.children as FakeEl[];
    el.parent = sec;
    kids.splice(kids.indexOf(h2) + 1, 0, el);
  };
  sec.children = [h2, body];
  return h2;
}

interface Answer {
  ok?: boolean;
  status?: number;
  body?: unknown;
  fail?: boolean;
}

// realPhases (#3471): load the real js/dashboard-attack-phases.js instead of a synthetic loadPhases.
function page(
  opts: { hidden?: string[]; caseId?: string; noVisibility?: boolean; realPhases?: boolean } = {},
) {
  const vis: Record<string, boolean> = {};
  for (const id of opts.hidden ?? []) vis[id] = false;
  const revealed = new Set<string>();
  const els = new Map<string, FakeSection | { value: string }>();
  const section = (id: string): FakeSection => {
    let s = els.get(id) as FakeSection | undefined;
    if (!s) {
      s = { id, dataset: {}, innerHTML: "" };
      els.set(id, s);
    }
    return s;
  };
  const caseEl = { value: opts.caseId ?? "CASE-A" };
  els.set("caseId", caseEl);
  // Every request the page makes, with a hand on when it answers.
  const requests: { url: string; answer(a?: Answer): void }[] = [];
  const fetch = (url: string) =>
    new Promise((resolve, reject) => {
      requests.push({
        url,
        answer: (a: Answer = {}) => {
          if (a.fail) return reject(new Error("offline"));
          const ok = a.ok ?? true;
          resolve({ ok, status: a.status ?? (ok ? 200 : 500), json: async () => a.body ?? {} });
        },
      });
    });
  // A stand-in for js/case-load-progress.js's reloader: it runs the loader only for the case on
  // screen, which is the guard the real one applies after a retire.
  const reloads: string[] = [];
  let onScreen: string | undefined;
  const DfirCaseLoadProgress = {
    runPanelReload: (key: string, caseId: string, run: () => void) => {
      reloads.push(key);
      if (onScreen !== undefined && caseId !== onScreen) return;
      run();
    },
  };
  // Two synthetic loaders that use the real guard: one panel with two independent requests, and a
  // second panel that shares its section (as attack mitigations and D3FEND share sec-d3fend).
  const paints: string[] = [];
  let tlsSeq = 0;
  // The sandbox itself, once loaded: the tracked reveal load patches ITS fetch, as the browser's.
  let sb: Record<string, unknown> = {};
  const globals: Record<string, unknown> = {
    document: {
      getElementById: (id: string) => (id.startsWith("sec-") ? section(id) : (els.get(id) ?? section(id))),
      createElement: (tag: string) => fakeEl(tag),
    },
    fetch,
    setTimeout: (fn: () => void, ms: number) => globalThis.setTimeout(fn, ms),
    clearTimeout: (t: unknown) => globalThis.clearTimeout(t as number),
    DfirCaseLoadProgress,
    // A loader that retires its own older request BEFORE asking skip(), as loadTlsGraph does: an
    // answer that is no longer the newest call's is dropped without painting.
    loadTlsGraph(caseId: string) {
      const seq = ++tlsSeq;
      const self = sb as unknown as DeferApi;
      if (self.DfirPanelDefer.skip("tlsGraph", caseId)) return;
      const f = sb.fetch as (u: string) => Promise<{ json(): Promise<unknown> }>;
      f(`/cases/${caseId}/tls-graph`)
        .then((r) => r.json())
        .then(() => {
          if (seq === tlsSeq) paints.push(`tls:${caseId}`);
        })
        .catch(() => {});
    },
    loadCloudCoverage(caseId: string) {
      const self = sb as unknown as DeferApi;
      if (self.DfirPanelDefer.skip("cloudCoverage", caseId)) return;
      const f = sb.fetch as (u: string) => Promise<{ json(): Promise<unknown> }>;
      f(`/cases/${caseId}/cloud-coverage`)
        .then((r) => r.json())
        .then(() => paints.push(`coverage:${caseId}`))
        .catch(() => {});
      f(`/cases/${caseId}/cloud-weaknesses`)
        .then((r) => r.json())
        .then(() => paints.push(`weak:${caseId}`))
        .catch(() => {});
    },
    // An eager panel outside the deferral: it never asks skip(), it just loads.
    loadActivityLog(caseId: string) {
      const f = sb.fetch as (u: string) => Promise<{ json(): Promise<unknown> }>;
      f(`/cases/${caseId}/activity`)
        .then((r) => r.json())
        .then(() => paints.push(`activity:${caseId}`))
        .catch(() => {});
    },
    loadD3fend(caseId: string) {
      const self = sb as unknown as DeferApi;
      if (self.DfirPanelDefer.skip("d3fend", caseId)) return;
      const f = sb.fetch as (u: string) => Promise<{ json(): Promise<unknown> }>;
      f(`/cases/${caseId}/d3fend-countermeasures`)
        .then((r) => r.json())
        .then(() => paints.push(`d3fend:${caseId}`))
        .catch(() => {});
    },
    loadAttackMitigations(caseId: string) {
      const self = sb as unknown as DeferApi;
      if (self.DfirPanelDefer.skip("attackMitigations", caseId)) return;
      const f = sb.fetch as (u: string) => Promise<{ json(): Promise<unknown> }>;
      f(`/cases/${caseId}/attack-mitigations`)
        .then((r) => r.json())
        .then(() => paints.push(`mitigations:${caseId}`))
        .catch(() => {});
    },
  };
  if (!opts.noVisibility) {
    Object.assign(globals, {
      loadSectionsVis: () => vis,
      isSectionVisible: (id: string, v: Record<string, boolean>) => v[id] !== false,
      isSectionRevealed: (id: string) => revealed.has(id),
    });
  }
  const preload = ["dashboard-escape.js", "dashboard-host-ranking.js"];
  if (opts.realPhases) preload.push("dashboard-attack-phases.js");
  const api = loadDashboardModule<DeferApi>("dashboard-panel-defer.js", preload, globals);
  sb = api as unknown as Record<string, unknown>;
  const d = api.DfirPanelDefer;
  return {
    api,
    d,
    requests,
    reloads,
    paints,
    section,
    urls: () => requests.map((r) => r.url),
    hide: (id: string) => {
      vis[id] = false;
      d.flushRevealed();
    },
    // What every reveal path ends in: the visibility changes, then applySectionsVis() runs and
    // calls flushRevealed().
    show: (id: string) => {
      vis[id] = true;
      d.flushRevealed();
    },
    paletteReveal: (id: string) => {
      revealed.add(id);
      d.flushRevealed();
    },
    // proceedConnect: #caseId changes, the reloader is retired (which resets the deferrals).
    switchCase: (id: string) => {
      caseEl.value = id;
      onScreen = id;
      d.reset(id || null);
    },
  };
}

describe("actionLive: an owner-less action's answer follows the case open, not a reload (#2937)", () => {
  it("stays live through a reopen of the same case; dies on another case or a cancel", () => {
    const p = page({ caseId: "CASE-A" });
    p.switchCase("CASE-A");
    const live = p.d.actionLive("CASE-A");
    p.switchCase("CASE-A");
    expect(live(), "reopening the case already open retired the action").toBe(true);
    p.switchCase("CASE-B");
    p.switchCase("CASE-A");
    expect(live(), "A -> B -> A kept the old answer alive").toBe(false);
    const again = p.d.actionLive("CASE-A");
    p.switchCase("");
    p.switchCase("CASE-A");
    expect(again(), "a cancel and a reopen kept the old answer alive").toBe(false);
  });
});

describe("a hidden section's heavy panel is not fetched on case open (#2854)", () => {
  it("skips the hidden panel and loads the visible one", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    p.api.loadHostRanking("CASE-A");
    expect(p.urls()).toEqual([]);
    p.show("sec-hostranking");
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
  });

  it("a visible panel loads exactly as before", () => {
    const p = page();
    p.api.loadHostRanking("CASE-A");
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
  });

  it("fails open: without the section-visibility functions every panel loads", () => {
    const p = page({ hidden: ["sec-hostranking"], noVisibility: true });
    p.api.loadHostRanking("CASE-A");
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
  });

  it("eagerOnly drops the hidden deferred entries so the strip counts only real loads", () => {
    const p = page({ hidden: ["sec-hostranking", "sec-geomap"] });
    const ran: string[] = [];
    const entries: [string, () => void][] = [
      ["custody", () => ran.push("custody")],
      ["hostRanking", () => ran.push("hostRanking")],
      ["geoMap", () => ran.push("geoMap")],
      ["d3fend", () => ran.push("d3fend")],
    ];
    const kept = p.d.eagerOnly(entries);
    expect(kept.map(([k]) => k)).toEqual(["custody", "d3fend"]);
    const tally = runPanelLoaders(kept);
    expect(tally.total).toBe(2);
    expect(tally.settled.size).toBe(2);
    // ...and the dropped ones load when their section is shown.
    p.show("sec-hostranking");
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
  });

  it("a loader that the guard skips issues no request, so a run settles it at once", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    const tally = runPanelLoaders([["hostRanking", () => p.api.loadHostRanking("CASE-A")]]);
    expect(tally.settled.has("hostRanking")).toBe(true);
    expect(p.urls()).toEqual([]);
  });
});

describe("revealing a section loads it once (#2854)", () => {
  it("through the palette's in-memory reveal", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    p.api.loadHostRanking("CASE-A");
    p.paletteReveal("sec-hostranking");
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
    expect(p.reloads).toEqual(["hostRanking"]); // through the page's shared request cap
  });

  it("several live pushes while hidden give one load on reveal, and a second reveal none", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    for (let i = 0; i < 3; i++) p.api.loadHostRanking("CASE-A");
    p.show("sec-hostranking");
    p.hide("sec-hostranking");
    p.show("sec-hostranking");
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
  });

  it("a direct load after the section became visible supersedes the queued reveal", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    p.api.loadHostRanking("CASE-A");
    // Visible again, but applySectionsVis has not run yet; a direct call (a refresh) loads it.
    (p.api as unknown as { loadSectionsVis(): Record<string, boolean> }).loadSectionsVis()[
      "sec-hostranking"
    ] = true;
    p.api.loadHostRanking("CASE-A");
    p.d.flushRevealed();
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
  });

  it("flushRevealed with nothing pending does nothing (it runs on every render)", () => {
    const p = page();
    p.d.flushRevealed();
    expect(p.reloads).toEqual([]);
  });
});

describe("a case switch while a panel is deferred (#2854)", () => {
  it("drops the old case's pending load; the reveal loads the case on screen", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    p.api.loadHostRanking("CASE-A");
    p.switchCase("CASE-B");
    p.show("sec-hostranking");
    expect(p.urls()).toEqual([]); // nothing was pending for B yet
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    p.show("sec-hostranking");
    expect(p.urls()).toEqual(["/cases/CASE-B/host-ranking"]);
  });

  it("a cancelled load (no case on screen) loads nothing on reveal", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    p.api.loadHostRanking("CASE-A");
    p.switchCase("");
    p.show("sec-hostranking");
    expect(p.urls()).toEqual([]);
  });
});

describe("a revealed panel never shows the previous case's content (#2854)", () => {
  async function loadedForA(hidden: string[] = []) {
    const p = page({ hidden });
    p.api.loadHostRanking("CASE-A");
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    return p;
  }

  it("masks a hidden panel loaded for another case, and unmasks when this case's answer has painted", async () => {
    const p = await loadedForA();
    p.switchCase("CASE-B");
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    const sec = p.section("sec-hostranking");
    expect(sec.dataset.panelStale).toMatch(/Loading/);
    p.show("sec-hostranking");
    expect(sec.dataset.panelStale).toMatch(/Loading/); // the request is out, nothing painted yet
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(sec.dataset.panelStale).toBeUndefined();
  });

  it("does not mask a panel that was never loaded on this page", () => {
    const p = page({ hidden: ["sec-hostranking"] });
    p.api.loadHostRanking("CASE-A");
    expect(p.section("sec-hostranking").dataset.panelStale).toBeUndefined();
  });

  it("keeps the mask, with a failure line, when this case's load fails", async () => {
    const p = await loadedForA();
    p.switchCase("CASE-B");
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    p.show("sec-hostranking");
    p.requests[1].answer({ ok: false, status: 503 });
    await flushAll();
    expect(p.section("sec-hostranking").dataset.panelStale).toMatch(/could not be loaded/);
  });

  it("a 501 is an answer (the route is not configured), not a failure", async () => {
    const p = await loadedForA();
    p.switchCase("CASE-B");
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    p.show("sec-hostranking");
    p.requests[1].answer({ ok: false, status: 501 });
    await flushAll();
    expect(p.section("sec-hostranking").dataset.panelStale).toBeUndefined();
  });

  it("a later push after a failed reveal retries through a tracked load and can clear the mask", async () => {
    const p = await loadedForA();
    p.switchCase("CASE-B");
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    p.show("sec-hostranking");
    p.requests[1].answer({ fail: true });
    await flushAll();
    p.api.loadHostRanking("CASE-B"); // visible, masked: becomes a tracked load
    await flushAll();
    expect(p.urls()).toEqual([
      "/cases/CASE-A/host-ranking",
      "/cases/CASE-B/host-ranking",
      "/cases/CASE-B/host-ranking",
    ]);
    p.requests[2].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section("sec-hostranking").dataset.panelStale).toBeUndefined();
  });

  it("waits for EVERY request of the section: two fetches in one panel, two panels in one section", async () => {
    const p = page();
    p.api.DfirPanelDefer.skip("cloudCoverage", "CASE-A"); // marks it loaded on this page
    (p.api as unknown as { loadCloudCoverage(c: string): void }).loadCloudCoverage("CASE-A");
    (p.api as unknown as { loadD3fend(c: string): void }).loadD3fend("CASE-A");
    (p.api as unknown as { loadAttackMitigations(c: string): void }).loadAttackMitigations("CASE-A");
    for (const r of p.requests) r.answer();
    await flushAll();
    p.switchCase("CASE-B");
    p.hide("sec-cloud-coverage");
    p.hide("sec-d3fend");
    const a = p.api as unknown as {
      loadCloudCoverage(c: string): void;
      loadD3fend(c: string): void;
      loadAttackMitigations(c: string): void;
    };
    a.loadCloudCoverage("CASE-B");
    a.loadD3fend("CASE-B");
    a.loadAttackMitigations("CASE-B");
    p.show("sec-cloud-coverage");
    p.show("sec-d3fend");
    const fresh = p.requests.slice(4);
    expect(fresh.map((r) => r.url)).toEqual([
      "/cases/CASE-B/cloud-coverage",
      "/cases/CASE-B/cloud-weaknesses",
      "/cases/CASE-B/d3fend-countermeasures",
      "/cases/CASE-B/attack-mitigations",
    ]);
    fresh[0].answer();
    fresh[2].answer();
    await flushAll();
    expect(p.section("sec-cloud-coverage").dataset.panelStale).toMatch(/Loading/);
    expect(p.section("sec-d3fend").dataset.panelStale).toMatch(/Loading/);
    fresh[1].answer();
    fresh[3].answer();
    await flushAll();
    expect(p.section("sec-cloud-coverage").dataset.panelStale).toBeUndefined();
    expect(p.section("sec-d3fend").dataset.panelStale).toBeUndefined();
  });

  it("two panels of one section retrying on separate timers: one success does not unmask over a failure", async () => {
    const p = page();
    const a = p.api as unknown as { loadD3fend(c: string): void; loadAttackMitigations(c: string): void };
    a.loadD3fend("CASE-A");
    a.loadAttackMitigations("CASE-A");
    for (const r of p.requests) r.answer();
    await flushAll();
    p.switchCase("CASE-B");
    p.hide("sec-d3fend");
    a.loadD3fend("CASE-B");
    a.loadAttackMitigations("CASE-B");
    p.show("sec-d3fend");
    p.requests[2].answer({ fail: true });
    p.requests[3].answer({ fail: true });
    await flushAll();
    expect(p.section("sec-d3fend").dataset.panelStale).toMatch(/could not be loaded/);
    // The two debounced reloads fire separately, each becoming its own tracked load.
    a.loadD3fend("CASE-B");
    await flushAll();
    a.loadAttackMitigations("CASE-B");
    await flushAll();
    expect(p.urls().slice(4)).toEqual([
      "/cases/CASE-B/d3fend-countermeasures",
      "/cases/CASE-B/attack-mitigations",
    ]);
    p.requests[5].answer(); // mitigations: fine
    p.requests[4].answer({ fail: true }); // D3FEND: still failing, A's countermeasures still drawn
    await flushAll();
    expect(p.section("sec-d3fend").dataset.panelStale).toMatch(/could not be loaded/);
    a.loadD3fend("CASE-B");
    await flushAll();
    p.requests[6].answer();
    await flushAll();
    expect(p.section("sec-d3fend").dataset.panelStale).toBeUndefined();
  });

  it("an answer for a case the analyst has left neither paints nor unmasks", async () => {
    const p = await loadedForA();
    p.switchCase("CASE-B");
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    p.show("sec-hostranking");
    p.switchCase("CASE-C"); // B's reveal load is still out
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section("sec-hostranking").dataset.panelStale).toMatch(/Loading/);
  });

  it("an untracked load for another case forgets the owner, so going back masks again", async () => {
    const p = await loadedForA(); // A loaded, visible, untracked
    p.switchCase("CASE-B");
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    p.show("sec-hostranking");
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll(); // B owns it now (tracked success)
    p.switchCase("CASE-C");
    p.api.loadHostRanking("CASE-C"); // visible, untracked: C's content, owner unknown
    p.switchCase("CASE-B");
    p.hide("sec-hostranking");
    p.api.loadHostRanking("CASE-B");
    expect(p.section("sec-hostranking").dataset.panelStale).toMatch(/Loading/);
  });
});

// #2894: a deferred panel that is VISIBLE when the case changes kept the previous case's content,
// unmarked, until its own load for the new case painted. The case-open fan-out now masks it and
// runs its load tracked IN PLACE — same fan-out, same moment, same strip count.
describe("a panel visible at a case switch is masked until this case's load paints (#2894)", () => {
  type Entry = [string, () => void];
  const SEC = "sec-hostranking";
  // proceedConnect: #caseId changes, the reloads are retired, then the fan-out goes through eagerOnly.
  function open(p: ReturnType<typeof page>, caseId: string, run?: () => void): Entry[] {
    p.switchCase(caseId);
    return p.d.eagerOnly<Entry>([
      ["custody", () => {}],
      ["hostRanking", run ?? (() => p.api.loadHostRanking(caseId))],
    ]);
  }
  const runAll = (entries: Entry[]) => entries.forEach(([, run]) => run());
  async function loadedForA() {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    return p;
  }

  it("the first case open on the page is unmasked once its answer painted", async () => {
    const p = await loadedForA();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("masks at the switch, keeps the load in the fan-out, and unmasks once this case's answer painted", async () => {
    const p = await loadedForA();
    const kept = open(p, "CASE-B");
    expect(kept.map(([k]) => k)).toEqual(["custody", "hostRanking"]); // strip total unchanged
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    runAll(kept);
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking", "/cases/CASE-B/host-ranking"]);
    expect(p.reloads).toEqual([]); // not moved out to the debounced reloader
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/); // out, nothing painted yet
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a failed load keeps the mask with the failure line", async () => {
    for (const answer of [{ ok: false, status: 503 }, { fail: true }]) {
      const p = await loadedForA();
      runAll(open(p, "CASE-B"));
      p.requests[1].answer(answer);
      await flushAll();
      expect(p.section(SEC).dataset.panelStale).toMatch(/could not be loaded/);
    }
  });

  it("a loader that settles with no request is never left masked", async () => {
    const p = await loadedForA();
    const kept = open(p, "CASE-B", () => {}); // e.g. a gate that has nothing to ask for this case
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    const tally = runPanelLoaders(kept);
    expect(tally.settled.size).toBe(2);
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("reconnecting to the case whose load already painted masks nothing", async () => {
    const p = await loadedForA();
    runAll(open(p, "CASE-B"));
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    open(p, "CASE-B");
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("an answer for the case the analyst has left does not unmask the next one", async () => {
    const p = await loadedForA();
    runAll(open(p, "CASE-B"));
    runAll(open(p, "CASE-C")); // B's load is still out
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    p.requests[2].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a section masked while hidden and shown at the next case open loads in the fan-out too", async () => {
    const p = await loadedForA();
    p.switchCase("CASE-B");
    p.hide(SEC);
    p.api.loadHostRanking("CASE-B"); // deferred and masked
    (p.api as unknown as { loadSectionsVis(): Record<string, boolean> }).loadSectionsVis()[SEC] = true;
    const kept = open(p, "CASE-C");
    expect(kept.map(([k]) => k)).toEqual(["custody", "hostRanking"]);
    runAll(kept);
    expect(p.reloads).toEqual([]);
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("runs nested inside the real case-open runner: counted there, and an abort leaves it masked", async () => {
    const p = await loadedForA();
    const sandbox = p.api as unknown as { fetch: unknown };
    const own = sandbox.fetch as (u: string) => Promise<unknown>;
    const nodeFetch = globalThis.fetch;
    // The sandbox's fetch reaches the global the runner patches, as one page's fetch would.
    globalThis.fetch = own as typeof fetch;
    sandbox.fetch = (u: string) => (globalThis.fetch as unknown as typeof own)(u);
    try {
      const ac = new AbortController();
      const tally = runPanelLoaders(open(p, "CASE-B"), undefined, { signal: ac.signal });
      expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking", "/cases/CASE-B/host-ranking"]);
      expect(tally.settled.has("hostRanking")).toBe(false); // the runner sees the request too
      // A cancel aborts the fan-out and retires the reloads (abandonCaseLoad); an answer that
      // still lands for the abandoned load must not lift the mask.
      ac.abort();
      p.switchCase("");
      p.requests[1].answer({ body: { ranks: [] } });
      await flushAll();
      // Still masked; since #2900 it no longer claims to be loading.
      expect(p.section(SEC).dataset.panelStale).toMatch(/stopped/);
    } finally {
      globalThis.fetch = nodeFetch;
      sandbox.fetch = own;
    }
  });
});

// First-load mask: on a big case a panel could sit on its "—" placeholder for minutes on the FIRST case open
// of the page, because the mask only covered a section holding another case's content. A shown
// panel's first load now says it is loading too; a failure then hands the panel back to its own
// failure text (there is nothing from another case to hide), and a cancel says it stopped.
describe("a panel's first load on the page says it is loading", () => {
  type Entry = [string, () => void];
  const SEC = "sec-hostranking";
  const ACT = "sec-activity";
  function open(p: ReturnType<typeof page>, caseId: string): Entry[] {
    p.switchCase(caseId);
    return p.d.eagerOnly<Entry>([
      ["custody", () => {}],
      ["hostRanking", () => p.api.loadHostRanking(caseId)],
      ["activityLog", () => p.api.loadActivityLog(caseId)],
    ]);
  }
  const runAll = (entries: Entry[]) => entries.forEach(([, run]) => run());

  it("the first case open masks a shown panel until its answer painted", async () => {
    const p = page();
    const kept = open(p, "CASE-A");
    expect(kept.map(([k]) => k)).toEqual(["custody", "hostRanking", "activityLog"]);
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    runAll(kept);
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/); // out, nothing painted yet
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a failed first load lifts the mask so the panel's own failure text shows", async () => {
    for (const answer of [{ ok: false, status: 503 }, { fail: true }]) {
      const p = page();
      runAll(open(p, "CASE-A"));
      p.requests[0].answer(answer);
      await flushAll();
      expect(p.section(SEC).dataset.panelStale).toBeUndefined();
    }
  });

  it("a 501 first load is an answer and lifts the mask", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests[0].answer({ ok: false, status: 501 });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a cancel during the first load says it stopped, not that it is loading", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.switchCase("");
    expect(p.section(SEC).dataset.panelStale).toMatch(/stopped/);
  });

  it("a section hidden at the first open is not masked, and says it is loading when revealed", async () => {
    const p = page({ hidden: [SEC] });
    const kept = open(p, "CASE-A");
    expect(kept.map(([k]) => k)).toEqual(["custody", "activityLog"]);
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
    p.show(SEC);
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking"]);
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a failed first reveal load lifts the mask too", async () => {
    const p = page({ hidden: [SEC] });
    open(p, "CASE-A");
    p.show(SEC);
    p.requests[0].answer({ ok: false, status: 503 });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a failed load over ANOTHER case's content still keeps the failure line", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    runAll(open(p, "CASE-B"));
    p.requests[2].answer({ ok: false, status: 503 });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toMatch(/could not be loaded/);
  });

  it("a case open after a failed load says it is loading again, not that it failed", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    runAll(open(p, "CASE-B"));
    p.requests[2].answer({ ok: false, status: 503 });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toMatch(/could not be loaded/);
    open(p, "CASE-C");
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
  });

  it("an eager panel outside the deferral is masked on its first load and unmasked by its answer", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    expect(p.section(ACT).dataset.panelStale).toMatch(/Loading/);
    p.requests[1].answer({ body: {} });
    await flushAll();
    expect(p.paints).toContain("activity:CASE-A");
    expect(p.section(ACT).dataset.panelStale).toBeUndefined();
  });

  it("an eager panel outside the deferral is masked at a switch while it holds another case's content", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests.forEach((r) => r.answer({ body: {} }));
    await flushAll();
    runAll(open(p, "CASE-B"));
    expect(p.section(ACT).dataset.panelStale).toMatch(/Loading/);
    p.requests[3].answer({ body: {} });
    await flushAll();
    expect(p.section(ACT).dataset.panelStale).toBeUndefined();
  });

  it("an eager panel outside the deferral is never left masked by a failure, even over another case", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests.forEach((r) => r.answer({ body: {} }));
    await flushAll();
    runAll(open(p, "CASE-B"));
    p.requests[3].answer({ ok: false, status: 503 });
    await flushAll();
    expect(p.section(ACT).dataset.panelStale).toBeUndefined();
    p.api.loadActivityLog("CASE-B"); // its next reload paints in plain sight
    p.requests[4].answer({ body: {} });
    await flushAll();
    expect(p.paints).toContain("activity:CASE-B");
  });

  it("a hidden eager panel outside the deferral still loads at open, unmasked", () => {
    const p = page({ hidden: [ACT] });
    const kept = open(p, "CASE-A");
    expect(kept.map(([k]) => k)).toEqual(["custody", "hostRanking", "activityLog"]);
    expect(p.section(ACT).dataset.panelStale).toBeUndefined();
  });

  it("reopening the case whose panels already painted masks nothing", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests.forEach((r) => r.answer({ body: {} }));
    await flushAll();
    open(p, "CASE-A");
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
    expect(p.section(ACT).dataset.panelStale).toBeUndefined();
  });
});

// ── source pins: the wiring that the behaviour above depends on ────────────────────────────────
const GUARD = (key: string) =>
  new RegExp(
    `typeof DfirPanelDefer !== "undefined" && DfirPanelDefer\\.skip\\("${key}", caseId\\)\\) return;`,
  );

describe("a cancelled case load does not leave masks saying it is loading (#2900)", () => {
  type Entry = [string, () => void];
  const SEC = "sec-hostranking";
  function open(p: ReturnType<typeof page>, caseId: string): Entry[] {
    p.switchCase(caseId);
    return p.d.eagerOnly<Entry>([["hostRanking", () => p.api.loadHostRanking(caseId)]]);
  }
  const runAll = (entries: Entry[]) => entries.forEach(([, run]) => run());
  async function maskedForB() {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    runAll(open(p, "CASE-B")); // masked, B's load out
    return p;
  }

  it("a cancel turns 'Loading' into a line that says nothing is loading, and keeps the mask", async () => {
    const p = await maskedForB();
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    p.switchCase(""); // abandonCaseLoad -> retirePanelReloads(null)
    expect(p.section(SEC).dataset.panelStale).not.toMatch(/Loading/);
    expect(p.section(SEC).dataset.panelStale).toMatch(/stopped/);
    // B's answer, arriving after the cancel, neither unmasks nor brings "Loading" back.
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toMatch(/stopped/);
  });

  it("a hidden masked section also stops saying 'Loading' on a cancel", async () => {
    const p = page({ hidden: [SEC] });
    p.show(SEC);
    p.api.loadHostRanking("CASE-A");
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    p.switchCase("CASE-B");
    p.hide(SEC);
    p.api.loadHostRanking("CASE-B");
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    p.switchCase("");
    expect(p.section(SEC).dataset.panelStale).toMatch(/stopped/);
  });

  it("opening a case again says 'Loading' and unmasks once that case's answer painted", async () => {
    const p = await maskedForB();
    p.switchCase("");
    const kept = open(p, "CASE-B");
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    runAll(kept);
    p.requests[2].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a hidden stopped section says 'Loading' again at the next open and loads on reveal", async () => {
    const p = await maskedForB();
    p.switchCase("");
    p.hide(SEC);
    open(p, "CASE-C"); // hidden: deferred, not in the fan-out
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
    p.show(SEC);
    expect(p.urls().at(-1)).toBe("/cases/CASE-C/host-ranking");
    p.requests.at(-1)!.answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("an unmasked section stays unmasked on a cancel", async () => {
    const p = page();
    runAll(open(p, "CASE-A"));
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    p.switchCase("");
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });
});

// #3463: on a large case every live push re-ran a masked panel's load before the previous one had
// answered. Each new tracked load retired the one still out, so no load ever finished as the newest
// and "Loading this case's data…" stayed over a panel that had already painted. A push while this
// case's tracked load is out now waits for it, and one follow-up load fetches the latest data.
describe("live pushes while a masked panel's load is out do not keep it masked (#3463)", () => {
  const SEC = "sec-hostranking";
  async function maskedLoadOutForB() {
    const p = page();
    p.api.loadHostRanking("CASE-A");
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    p.switchCase("CASE-B");
    p.hide(SEC);
    p.api.loadHostRanking("CASE-B");
    p.show(SEC); // B's tracked load is out: requests[1]
    return p;
  }

  it("pushes during the load start no new request; its answer unmasks, then one follow-up loads", async () => {
    const p = await maskedLoadOutForB();
    for (let i = 0; i < 3; i++) {
      p.api.loadHostRanking("CASE-B"); // a debounced reload per push, faster than the server answers
      await flushAll();
    }
    expect(p.urls()).toEqual(["/cases/CASE-A/host-ranking", "/cases/CASE-B/host-ranking"]);
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
    expect(p.urls().slice(2)).toEqual(["/cases/CASE-B/host-ranking"]); // exactly one follow-up
    p.requests[2].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.urls()).toHaveLength(3);
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("no push during the load: no follow-up", async () => {
    const p = await maskedLoadOutForB();
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.urls()).toHaveLength(2);
  });

  it("hiding and showing the section while the load is out does not restart it", async () => {
    const p = await maskedLoadOutForB();
    p.hide(SEC);
    p.api.loadHostRanking("CASE-B"); // a push while hidden: deferred
    p.show(SEC);
    await flushAll();
    expect(p.urls()).toHaveLength(2);
    p.requests[1].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
    expect(p.urls().slice(2)).toEqual(["/cases/CASE-B/host-ranking"]);
  });

  it("a failed load with a push queued retries once and can still unmask", async () => {
    const p = await maskedLoadOutForB();
    p.api.loadHostRanking("CASE-B");
    p.requests[1].answer({ fail: true });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toMatch(/could not be loaded/);
    expect(p.urls().slice(2)).toEqual(["/cases/CASE-B/host-ranking"]);
    p.requests[2].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a case switch drops the wait: the next case's load is not held behind the old one", async () => {
    const p = await maskedLoadOutForB();
    p.api.loadHostRanking("CASE-B"); // queued behind B's load
    p.switchCase("CASE-C");
    p.api.loadHostRanking("CASE-C");
    await flushAll();
    expect(p.urls().slice(2)).toEqual(["/cases/CASE-C/host-ranking"]);
    p.requests[1].answer({ body: { ranks: [] } }); // B's late answer: no follow-up for B
    await flushAll();
    expect(p.urls().filter((u) => u.includes("CASE-B"))).toHaveLength(1);
    expect(p.section(SEC).dataset.panelStale).toMatch(/Loading/);
  });

  it("a load that never answers stops holding the panel back after a while", async () => {
    const p = await maskedLoadOutForB();
    p.api.loadHostRanking("CASE-B");
    await flushAll();
    expect(p.urls()).toHaveLength(2);
    const later = Date.now() + 120_000; // requests[1] is hung
    const clock = vi.spyOn(Date, "now").mockReturnValue(later);
    try {
      p.api.loadHostRanking("CASE-B");
      await flushAll();
    } finally {
      clock.mockRestore();
    }
    expect(p.urls().slice(2)).toEqual(["/cases/CASE-B/host-ranking"]);
    p.requests[2].answer({ body: { ranks: [] } });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("a loader that retires its own older request before skip() is not waited on", async () => {
    const p = page();
    const a = p.api as unknown as { loadTlsGraph(c: string): void };
    a.loadTlsGraph("CASE-A");
    p.requests[0].answer();
    await flushAll();
    p.switchCase("CASE-B");
    p.hide("sec-tls-graph");
    a.loadTlsGraph("CASE-B");
    p.show("sec-tls-graph"); // requests[1]
    a.loadTlsGraph("CASE-B"); // a second call: the loader has already retired requests[1]
    await flushAll();
    expect(p.urls().slice(1)).toEqual(["/cases/CASE-B/tls-graph", "/cases/CASE-B/tls-graph"]);
    p.requests[1].answer(); // dropped by the loader: nothing of B is drawn yet
    await flushAll();
    expect(p.paints).toEqual(["tls:CASE-A"]);
    expect(p.section("sec-tls-graph").dataset.panelStale).toMatch(/Loading/);
    p.requests[2].answer();
    await flushAll();
    expect(p.paints).toEqual(["tls:CASE-A", "tls:CASE-B"]);
    expect(p.section("sec-tls-graph").dataset.panelStale).toBeUndefined();
  });

  // #3471: Attack Phases is re-run on every state push, so it must wait like any other panel.
  it("pushes while B's masked Attack Phases load is out start no new request; its answer lifts the mask", async () => {
    const SEC = "sec-phases";
    const p = page({ realPhases: true });
    const a = p.api as unknown as { loadPhases(c: string): void };
    p.switchCase("CASE-A");
    a.loadPhases("CASE-A");
    p.requests[0].answer({ body: [] });
    await flushAll();
    p.switchCase("CASE-B");
    p.hide(SEC);
    a.loadPhases("CASE-B");
    p.show(SEC); // B's tracked load is out: requests[1]
    for (let i = 0; i < 3; i++) {
      a.loadPhases("CASE-B"); // a debounced reload per push, faster than the server answers
      await flushAll();
    }
    expect(p.urls().filter((u) => u.includes("CASE-B"))).toHaveLength(1);
    p.requests[1].answer({ body: [] });
    await flushAll();
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
    expect(p.urls().slice(2)).toEqual(["/cases/CASE-B/phases"]); // exactly one follow-up
    p.requests[2].answer({ body: [] });
    await flushAll();
    expect(p.urls()).toHaveLength(3);
    expect(p.section(SEC).dataset.panelStale).toBeUndefined();
  });

  it("every deferred loader that does work before its skip() call is listed as not waited on", () => {
    const d = page().d;
    const panels = d.panels();
    const listed = new Set(d.retiresBeforeSkip());
    const files = readdirSync(JS).filter((f) => f.endsWith(".js"));
    const doesWork = new Set<string>();
    for (const [key, [, loader]] of Object.entries(panels)) {
      const file = files.find((f) => read(f).includes(`DfirPanelDefer.skip("${key}"`));
      expect(file, `${key}: no loader calls skip("${key}")`).toBeTruthy();
      const src = read(file as string);
      const start = src.search(new RegExp(`function ${loader}\\(`));
      const end = src.indexOf(`DfirPanelDefer.skip("${key}"`, start);
      expect(start, `${key}: ${loader} not found`).toBeGreaterThanOrEqual(0);
      // Code only, comments out: what runs before the loader asks whether to load.
      const before = src
        .slice(start, end)
        .replace(/\/\/.*$/gm, "")
        .replace(/\/\*[\s\S]*?\*\//g, "");
      if (/\+\+|--[A-Za-z_]|\brender[A-Z]\w*\(|innerHTML|\.clear\(\)/.test(before)) doesWork.add(key);
    }
    expect([...doesWork].sort()).toEqual([...listed].sort());
  });

  it("a shared section: a failed refresh after this case painted does not hold the mask", async () => {
    const p = page();
    const a = p.api as unknown as { loadD3fend(c: string): void; loadAttackMitigations(c: string): void };
    a.loadD3fend("CASE-A");
    a.loadAttackMitigations("CASE-A");
    for (const r of p.requests) r.answer();
    await flushAll();
    p.switchCase("CASE-B");
    p.hide("sec-d3fend");
    a.loadD3fend("CASE-B");
    a.loadAttackMitigations("CASE-B");
    p.show("sec-d3fend"); // requests[2] d3fend, requests[3] mitigations
    p.requests[2].answer(); // D3FEND painted B
    await flushAll();
    a.loadD3fend("CASE-B"); // a push: D3FEND refreshes while mitigations is still out
    await flushAll();
    p.requests[4].answer({ fail: true }); // the refresh fails; B's countermeasures stay drawn
    await flushAll();
    expect(p.section("sec-d3fend").dataset.panelStale).toMatch(/Loading/);
    p.requests[3].answer(); // mitigations painted B
    await flushAll();
    expect(p.section("sec-d3fend").dataset.panelStale).toBeUndefined();
  });
});

// #3463: the mask's text was drawn at a fixed height and sat on top of a header that wrapped onto
// two lines. It is now a real element right under the header, so it moves with it.
describe("the mask's message sits under the section header (#3463)", () => {
  const SEC = "sec-hostranking";
  it("is inserted right after the h2 with the mask's text, updated in place, and removed on unmask", async () => {
    const p = page();
    const sec = p.section(SEC);
    withHeader(sec);
    p.api.loadHostRanking("CASE-A");
    p.requests[0].answer({ body: { ranks: [] } });
    await flushAll();
    p.switchCase("CASE-B");
    p.hide(SEC);
    p.api.loadHostRanking("CASE-B");
    const kids = () => sec.children as FakeEl[];
    expect(kids()).toHaveLength(3);
    const msg = kids()[1];
    expect(msg.className).toBe("panel-stale-msg");
    expect(msg.textContent).toBe(sec.dataset.panelStale);
    p.show(SEC);
    p.requests[1].answer({ fail: true });
    await flushAll();
    expect(kids()).toHaveLength(3); // the same element, new text
    expect(kids()[1].textContent).toMatch(/could not be loaded/);
    p.api.loadHostRanking("CASE-B");
    await flushAll();
    p.requests[2].answer({ body: { ranks: [] } });
    await flushAll();
    expect(sec.dataset.panelStale).toBeUndefined();
    expect(kids().map((k) => k.tagName)).toEqual(["H2", "DIV"]);
  });

  it("the stylesheet hides the panel body but not the message, and keeps no fixed-height overlay", () => {
    const css = readFileSync(new URL("../../../public/css/dashboard-sections.css", import.meta.url), "utf8");
    expect(css).toMatch(
      /section\[data-panel-stale\] > :not\(h2\):not\(\.panel-stale-msg\)\s*\{\s*visibility: hidden/,
    );
    expect(css).not.toMatch(/section\[data-panel-stale\]::after\s*\{[^}]*top: 3\.2em/);
  });
});

describe("the deferral is wired into every deferred loader and every reveal path (#2854)", () => {
  const p = page();
  const panels = p.d.panels();

  it.each(Object.entries(panels))("%s's loader carries the guard", (key, [, loader]) => {
    const file = readdirJs().find((f) => new RegExp(`function ${loader}\\(`).test(read(f)));
    expect(file, loader).toBeTruthy();
    const src = read(file!);
    const start = src.search(new RegExp(`function ${loader}\\(`));
    const body = src.slice(start, start + 2500);
    expect(body).toMatch(GUARD(key));
  });

  it("every deferred key is a case-open loader with the same loader name", () => {
    const connect = read("dashboard-case-connect.js");
    for (const [key, [, loader]] of Object.entries(panels)) {
      expect(connect, key).toMatch(new RegExp(`\\["${key}", \\(\\) => ${loader}\\(caseId\\)\\]`));
    }
  });

  it("the eager loaders stay eager (their data or cleanup is used outside their section)", () => {
    for (const key of [
      "cockpit",
      "assetGraph",
      "iocProvenance",
      "iocRisk",
      "iocSources",
      "iocProvenanceChains",
      "hypotheses",
      "secondLook",
      "hostDuplicates",
      "superTimeline",
    ]) {
      expect(panels[key], key).toBeUndefined();
    }
  });

  it("every mask-only key is a case-open loader, never deferred, and its section is on the page", () => {
    const connect = read("dashboard-case-connect.js");
    const html = readFileSync(new URL("../dashboard.html", JS), "utf8");
    for (const [key, [sec]] of Object.entries(p.d.maskOnly())) {
      expect(connect, key).toMatch(new RegExp(`\\["${key}", \\(\\) =>`));
      expect(panels[key], key).toBeUndefined();
      expect(html, sec).toContain(`<section id="${sec}"`);
    }
  });

  it("the case-open fan-out passes through eagerOnly, and a retire resets the deferrals", () => {
    expect(read("dashboard-case-connect.js")).toMatch(
      /DfirPanelDefer \|\| \{ eagerOnly: \(l\) => l \}\)\.eagerOnly\(CASE_PANEL_LOADERS\)/,
    );
    expect(read("case-load-progress.js")).toMatch(/DfirPanelDefer\.reset\(caseId\)/);
  });

  it("applySectionsVis ends by flushing revealed panels, and the reveal set is readable", () => {
    const src = read("dashboard-section-order.js");
    const body = src.slice(
      src.indexOf("function applySectionsVis("),
      src.indexOf("function renderSecChecks("),
    );
    expect(body).toMatch(/DfirPanelDefer\.flushRevealed\(\)/);
    expect(src).toMatch(/window\.isSectionRevealed = /);
  });

  it("the two gap jumps reveal their section instead of scrolling to a hidden one", () => {
    const src = read("dashboard-data-act.js");
    expect(src).toMatch(/revealSection\("sec-gaps"\)/);
    expect(src).toMatch(/revealSection\("sec-evidence-gaps"\)/);
  });
});

function readdirJs(): string[] {
  return readdirSync(JS).filter((f) => f.endsWith(".js"));
}
