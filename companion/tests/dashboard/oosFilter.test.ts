// #3344: the forensic timeline's "Hide out-of-scope" toggle. The server names the spellings to hide;
// this file holds them per case, never applies another case's, never hides on unknown data,
// remembers the toggle per case and offers to turn it on after an out-of-scope decision.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface OosApi {
  activeCaseId: string | null;
  setOutOfScopeHosts(caseId: string, body: unknown): void;
  outOfScopeDeferred(caseId: string): Promise<void>;
  outOfScopeHideChosen(): boolean;
  outOfScopeRowsHidden(): boolean;
  isOutOfScopeAsset(asset: unknown): boolean;
  outOfScopeCountIn(list: Array<{ asset?: string }>): number;
  toggleOutOfScopeHidden(): Promise<void>;
  offerHideOutOfScope(caseId: string, host: string): boolean;
}

interface Btn {
  hidden: boolean;
  textContent: string;
  title: string;
  pressed: string;
  active: boolean;
  classList: { toggle(c: string, on: boolean): void };
  setAttribute(n: string, v: string): void;
}

function button(): Btn {
  const b: Btn = {
    hidden: true,
    textContent: "",
    title: "",
    pressed: "false",
    active: false,
    classList: { toggle: (_c, on) => (b.active = on) },
    setAttribute: (_n, v) => (b.pressed = v),
  };
  return b;
}

function ledger(spellings: string[], outOfScopeHosts: number, review = 0) {
  const hosts = Array.from({ length: outOfScopeHosts }, (_, i) => ({
    name: `h${i}`,
    effectiveStatus: "out-of-scope",
  }));
  return {
    hosts: [...hosts, { name: "x", effectiveStatus: "cleared" }],
    outOfScopeSpellings: spellings,
    outOfScopeShownForReview: review,
  };
}

function load(
  o: { store?: Record<string, string>; confirm?: boolean; fetchBody?: unknown; fetchOk?: boolean } = {},
) {
  const store = o.store ?? {};
  const btn = button();
  const calls: string[] = [];
  const confirms: string[] = [];
  let renders = 0;
  const api = loadDashboardModule<OosApi>("dashboard-oos-filter.js", [], {
    activeCaseId: "c1",
    document: { getElementById: (id: string) => (id === "evOosFilterBtn" ? btn : null) },
    localStorage: {
      getItem: (k: string) => (k in store ? store[k] : null),
      setItem: (k: string, v: string) => (store[k] = v),
    },
    DfirState: { lastFt: () => [] },
    renderTimelineEvents: () => renders++,
    confirm: (text: string) => {
      confirms.push(text);
      return o.confirm ?? false;
    },
    fetch: (url: string) => {
      calls.push(url);
      return Promise.resolve({
        ok: o.fetchOk ?? true,
        json: () => Promise.resolve(o.fetchBody ?? ledger([], 0)),
      });
    },
  });
  return { api, btn, calls, confirms, store, renders: () => renders };
}

describe("Hide out-of-scope (#3344)", () => {
  it("is off by default and hides nothing", () => {
    const { api, btn } = load();
    api.setOutOfScopeHosts("c1", ledger(["ws-042"], 1));
    expect(api.outOfScopeHideChosen()).toBe(false);
    expect(api.isOutOfScopeAsset("ws-042")).toBe(false);
    expect(btn.hidden).toBe(false);
    expect(btn.textContent).toBe("Hide out-of-scope (1)");
  });

  it("matches the canonicalised event host once turned on, and counts the rows", async () => {
    const { api, btn, store } = load();
    api.setOutOfScopeHosts("c1", ledger(["ws-042", "legacy"], 1));
    await api.toggleOutOfScopeHidden();
    expect(store["dfir.oosHidden.c1"]).toBe("1");
    expect(api.isOutOfScopeAsset(" WS-042. ")).toBe(true);
    expect(api.isOutOfScopeAsset("legacy")).toBe(true);
    expect(api.isOutOfScopeAsset("ws-042.example.test")).toBe(false);
    expect(api.isOutOfScopeAsset("")).toBe(false);
    expect(api.isOutOfScopeAsset(undefined)).toBe(false);
    expect(api.outOfScopeCountIn([{ asset: "ws-042" }, { asset: "ws-1" }, {}])).toBe(1);
    expect(btn.textContent).toBe("Out-of-scope hidden (1)");
    expect(btn.pressed).toBe("true");
    expect(btn.active).toBe(true);
  });

  it("keeps the button hidden when the case has no out-of-scope host and the toggle is off", () => {
    const { api, btn } = load();
    api.setOutOfScopeHosts("c1", ledger([], 0));
    expect(btn.hidden).toBe(true);
  });

  it("says how many out-of-scope hosts stay shown for review", () => {
    const { api, btn } = load();
    api.setOutOfScopeHosts("c1", ledger(["ws-3"], 3, 2));
    expect(btn.textContent).toBe("Hide out-of-scope (1)");
    expect(btn.title).toMatch(/2 out-of-scope host\(s\) stay shown because they need review/);
  });

  it("never applies another case's data, and reads each case's remembered toggle", async () => {
    const { api } = load({ store: { "dfir.oosHidden.c1": "1" } });
    api.setOutOfScopeHosts("c1", ledger(["ws-042"], 1));
    expect(api.isOutOfScopeAsset("ws-042")).toBe(true);
    api.activeCaseId = "c2";
    expect(api.outOfScopeHideChosen()).toBe(false);
    expect(api.isOutOfScopeAsset("ws-042")).toBe(false);
    api.activeCaseId = "c1";
    expect(api.isOutOfScopeAsset("ws-042")).toBe(true);
  });

  it("never hides on a failed load; the button says the filter is unavailable", () => {
    const { api, btn } = load({ store: { "dfir.oosHidden.c1": "1" } });
    api.setOutOfScopeHosts("c1", null);
    expect(api.outOfScopeHideChosen()).toBe(true);
    expect(api.outOfScopeRowsHidden()).toBe(false);
    expect(api.isOutOfScopeAsset("ws-042")).toBe(false);
    expect(btn.textContent).toBe("Out-of-scope filter unavailable");
    expect(btn.pressed).toBe("true");
  });

  it("when the Scope panel is deferred, fetches only if the remembered toggle is on", async () => {
    const off = load({ fetchBody: ledger(["ws-042"], 1) });
    await off.api.outOfScopeDeferred("c1");
    expect(off.calls).toEqual([]);
    expect(off.btn.hidden).toBe(false);
    expect(off.btn.textContent).toBe("Hide out-of-scope");
    await off.api.toggleOutOfScopeHidden();
    expect(off.calls).toEqual(["/cases/c1/host-scope"]);
    expect(off.api.isOutOfScopeAsset("ws-042")).toBe(true);

    const on = load({ store: { "dfir.oosHidden.c1": "1" }, fetchBody: ledger(["ws-042"], 1) });
    await on.api.outOfScopeDeferred("c1");
    expect(on.calls).toEqual(["/cases/c1/host-scope"]);
    expect(on.api.isOutOfScopeAsset("ws-042")).toBe(true);
    expect(on.btn.textContent).toBe("Out-of-scope hidden (1)");
  });

  it("drops its own fetch when a panel push or a case switch supersedes it", async () => {
    const { api } = load({ store: { "dfir.oosHidden.c1": "1" }, fetchBody: ledger(["stale-host"], 1) });
    const pending = api.outOfScopeDeferred("c1");
    api.setOutOfScopeHosts("c1", ledger(["fresh-host"], 1));
    await pending;
    expect(api.isOutOfScopeAsset("fresh-host")).toBe(true);
    expect(api.isOutOfScopeAsset("stale-host")).toBe(false);

    const second = load({
      store: { "dfir.oosHidden.c1": "1", "dfir.oosHidden.c2": "1" },
      fetchBody: ledger(["a"], 1),
    });
    const p = second.api.outOfScopeDeferred("c1");
    second.api.activeCaseId = "c2";
    await p;
    second.api.activeCaseId = "c1";
    expect(second.api.isOutOfScopeAsset("a")).toBe(false);
  });

  it("a failed own fetch hides nothing", async () => {
    const { api, btn } = load({ store: { "dfir.oosHidden.c1": "1" }, fetchOk: false });
    await api.outOfScopeDeferred("c1");
    expect(api.isOutOfScopeAsset("ws-042")).toBe(false);
    expect(btn.textContent).toBe("Out-of-scope filter unavailable");
  });

  it("offers to turn the toggle on after an out-of-scope decision; OK turns it on", () => {
    const { api, confirms, store } = load({ confirm: true });
    api.setOutOfScopeHosts("c1", ledger(["ws-042"], 1));
    expect(api.offerHideOutOfScope("c1", "ws-042")).toBe(true);
    expect(confirms[0]).toMatch(/every host marked out of scope \(not stale\), not only ws-042/);
    expect(api.outOfScopeHideChosen()).toBe(true);
    expect(store["dfir.oosHidden.c1"]).toBe("1");
    // Already on: no second offer.
    expect(api.offerHideOutOfScope("c1", "ws-042")).toBe(false);
    expect(confirms).toHaveLength(1);
  });

  it("Cancel leaves the toggle off; no offer for a host that is not hideable or another case", () => {
    const { api, confirms } = load({ confirm: false });
    api.setOutOfScopeHosts("c1", ledger(["ws-042"], 1));
    expect(api.offerHideOutOfScope("c1", "ws-042")).toBe(false);
    expect(api.outOfScopeHideChosen()).toBe(false);
    expect(api.offerHideOutOfScope("c1", "ws-stale")).toBe(false);
    expect(api.offerHideOutOfScope("c2", "ws-042")).toBe(false);
    expect(confirms).toHaveLength(1);
  });
});

describe("timeline count label and filter key for Hide out-of-scope (#3344)", () => {
  interface DisplayApi {
    timelineCountLabel(o: Record<string, unknown>): { text: string; title: string };
    timelineFilterKey(f: Record<string, unknown>): string;
  }
  const display = () =>
    loadDashboardModule<DisplayApi>("dashboard-timeline-display.js", ["dashboard-escape.js"], {
      document: { getElementById: () => null, querySelectorAll: () => [] },
      localStorage: { getItem: () => null, setItem: () => {} },
      DfirState: { lastState: () => ({ forensicTimeline: [] }), lastFt: () => [] },
    });
  const base = { total: 52, totalFiltered: 52, pageSize: 0, page: 0, totalPages: 1, filtering: false };

  it("says how many rows the toggle hid, and that nothing was deleted", () => {
    const api = display();
    const label = api.timelineCountLabel({
      ...base,
      totalFiltered: 40,
      filtering: true,
      trustedHidden: 2,
      oosHidden: 10,
    });
    expect(label.text).toBe(
      "(40 of 52 events, 12 hidden by filters, 2 trusted hidden, 10 out-of-scope hidden)",
    );
    expect(label.title).toMatch(/Out-of-scope: 10 row\(s\) on hosts marked out of scope are hidden/);
    expect(api.timelineCountLabel(base).text).toBe("(52 events)");
  });

  it("the toggle is part of the filter identity (the page resets when it flips)", () => {
    const api = display();
    expect(api.timelineFilterKey({ caseId: "c1", oosHidden: true })).not.toBe(
      api.timelineFilterKey({ caseId: "c1", oosHidden: false }),
    );
  });
});
