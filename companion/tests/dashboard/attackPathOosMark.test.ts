// #3436: the Attack Path marks hosts that are out of scope. The marks come from the same server-resolved
// spellings as the timeline's "Hide out-of-scope" toggle (#3344), but do not depend on that toggle.
// Only the Hosts-view rows can be hidden, by the panel's own button. All data synthetic.
import { describe, expect, it } from "vitest";
import type { AttackPathApi } from "./dashboardApi.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface OosApi {
  activeCaseId: string | null;
  setOutOfScopeHosts(caseId: string, body: unknown): void;
  outOfScopeDeferred(caseId: string): Promise<void>;
  outOfScopeLiveChange(caseId: string): void;
  isOutOfScopeHostKnown(name: unknown): boolean;
  paintAttackPathOos(): void;
  toggleAttackPathOosHidden(): void;
}

// A tiny DOM: just what the painter touches.
class El {
  textContent = "";
  className = "";
  type = "";
  hidden = false;
  title = "";
  dataset: Record<string, string> = {};
  attrs: Record<string, string> = {};
  classes = new Set<string>();
  children: El[] = [];
  parent: El | null = null;
  classList = {
    toggle: (c: string, on: boolean) => (on ? this.classes.add(c) : this.classes.delete(c)),
  };
  constructor(
    public kind: string,
    text = "",
  ) {
    this.textContent = text;
  }
  setAttribute(n: string, v: string) {
    this.attrs[n] = v;
  }
  removeAttribute(n: string) {
    delete this.attrs[n];
  }
  add(...kids: El[]) {
    for (const k of kids) {
      k.parent = this;
      this.children.push(k);
    }
    return this;
  }
  all(): El[] {
    return this.children.flatMap((c) => [c, ...c.all()]);
  }
  querySelectorAll(sel: string): El[] {
    return this.all().filter((e) => e.kind === sel || (sel.startsWith(".") && e.className === sel.slice(1)));
  }
  querySelector(sel: string): El | null {
    return this.querySelectorAll(sel)[0] ?? null;
  }
  closest(sel: string): El | null {
    if (sel !== ".ap-lanes tr") return null;
    let p = this.parent;
    while (p && p.kind !== "tr") p = p.parent;
    return p && p.parent?.kind === ".ap-lanes" ? p : null;
  }
}

// Hop line: WKS-01 → wks-oos-01.example; Hosts view: one row per host plus "Host not named".
function panel() {
  const tabs = new El(".ap-tabs");
  const box = new El(".ap");
  const hop1 = new El(".ap-host", "WKS-01");
  const hop2 = new El(".ap-host", "WKS-OOS-01.example");
  const target = new El(".ap-host", "→ WKS-OOS-01.example");
  const rowA = new El("tr").add(new El("th").add(new El(".ap-host", "WKS-01")));
  const rowB = new El("tr").add(new El("th").add(new El(".ap-host", "WKS-OOS-01.example")));
  const rowNone = new El("tr").add(new El("th").add(new El(".ap-nohost", "Host not named")));
  const btn = new El("button"); // drawn hidden by the renderer (apOosButtonHtml)
  btn.className = "ap-oos-btn";
  btn.hidden = true;
  btn.dataset.act = "attackPathOosHide";
  box.add(
    tabs,
    btn,
    new El(".ap-hops").add(hop1, hop2),
    target,
    new El(".ap-lanes").add(rowA, rowB, rowNone),
  );
  const root = new El("#attackerPath").add(box);
  return { root, box, hop1, hop2, target, rowA, rowB, rowNone };
}

function ledger(spellings: string[]) {
  return {
    hosts: [{ name: "wks-oos-01.example", effectiveStatus: "out-of-scope" }],
    outOfScopeSpellings: spellings,
    outOfScopeShownForReview: 0,
  };
}

function load(o: { store?: Record<string, string>; storageThrows?: boolean; fetchBody?: unknown } = {}) {
  const store = o.store ?? {};
  const p = panel();
  const calls: string[] = [];
  const api = loadDashboardModule<OosApi>("dashboard-oos-filter.js", [], {
    activeCaseId: "c1",
    document: {
      getElementById: (id: string) => (id === "attackerPath" ? p.root : null),
    },
    localStorage: {
      getItem: (k: string) => {
        if (o.storageThrows) throw new Error("blocked");
        return k in store ? store[k] : null;
      },
      setItem: (k: string, v: string) => {
        if (o.storageThrows) throw new Error("blocked");
        store[k] = v;
      },
    },
    DfirState: { lastFt: () => [] },
    renderTimelineEvents: () => {},
    fetch: (url: string) => {
      calls.push(url);
      return Promise.resolve({ ok: true, json: () => Promise.resolve(o.fetchBody ?? ledger([])) });
    },
  });
  return { api, p, calls, store };
}

const button = (box: El) => box.children.find((c) => c.className === "ap-oos-btn");

describe("Attack Path out-of-scope marks (#3436)", () => {
  it("marks the hop, the move target and the Hosts row with the timeline toggle off, case-insensitive", () => {
    const { api, p } = load();
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example", "wks-oos-01"]));
    api.paintAttackPathOos();
    expect(api.isOutOfScopeHostKnown(" WKS-OOS-01.example. ")).toBe(true);
    for (const el of [p.hop2, p.target]) {
      expect(el.classes.has("ap-oos")).toBe(true);
      expect(el.attrs.title).toMatch(/out of scope in Host Scope/);
    }
    expect(p.rowB.classes.has("ap-oos")).toBe(true);
    expect(p.hop1.classes.has("ap-oos")).toBe(false);
    expect(p.rowA.classes.has("ap-oos")).toBe(false);
    expect(p.rowNone.classes.has("ap-oos")).toBe(false);
    const b = button(p.box)!;
    expect(b.hidden).toBe(false);
    expect(b.dataset.act).toBe("attackPathOosHide");
    expect(p.box.dataset.apOosHidden).toBe("");
  });

  it("marks nothing for a host the server left out (stale or finding-linked), or another case's data", () => {
    const { api, p } = load();
    api.setOutOfScopeHosts("c1", ledger([]));
    api.paintAttackPathOos();
    expect(p.hop2.classes.has("ap-oos")).toBe(false);
    expect(button(p.box)!.hidden).toBe(true);
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example"]));
    api.activeCaseId = "c2";
    api.paintAttackPathOos();
    expect(p.hop2.classes.has("ap-oos")).toBe(false);
    expect(p.hop2.attrs.title).toBeUndefined();
  });

  it("a ledger push repaints the marks, and a live change drops them until the refresh lands", () => {
    const { api, p } = load();
    api.paintAttackPathOos();
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example"]));
    expect(p.hop2.classes.has("ap-oos")).toBe(true);
    api.outOfScopeLiveChange("c1");
    expect(p.hop2.classes.has("ap-oos")).toBe(false);
  });

  it("fetches the ledger itself when the Scope panel never reported (hidden panel), once", async () => {
    const { api, p, calls } = load({ fetchBody: ledger(["wks-oos-01.example"]) });
    api.paintAttackPathOos();
    api.paintAttackPathOos(); // still loading: no second read
    expect(calls).toEqual(["/cases/c1/host-scope"]);
    await new Promise((r) => setTimeout(r, 0));
    expect(p.hop2.classes.has("ap-oos")).toBe(true);
    api.paintAttackPathOos(); // loaded: no further read
    expect(calls).toHaveLength(1);
  });

  it("fetches after a deferred Scope panel, but never retries a failed load from a repaint", async () => {
    const { api, calls } = load();
    await api.outOfScopeDeferred("c1");
    api.paintAttackPathOos();
    expect(calls).toHaveLength(1);
    api.setOutOfScopeHosts("c1", null); // failed
    api.paintAttackPathOos();
    expect(calls).toHaveLength(1);
  });

  it("asks again after leaving the case while its read was in flight", async () => {
    const { api, calls } = load({ fetchBody: ledger(["wks-oos-01.example"]) });
    api.paintAttackPathOos(); // c1's own read starts
    api.activeCaseId = "c2"; // the analyst leaves before it answers
    await new Promise((r) => setTimeout(r, 0));
    api.activeCaseId = "c1";
    api.paintAttackPathOos();
    expect(calls).toEqual(["/cases/c1/host-scope", "/cases/c1/host-scope"]);
  });

  it("the panel button hides only the marked Hosts rows, and the choice survives a repaint", () => {
    const { api, p, store } = load();
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example"]));
    api.paintAttackPathOos();
    api.toggleAttackPathOosHidden();
    expect(p.box.dataset.apOosHidden).toBe("1");
    expect(button(p.box)!.attrs["aria-pressed"]).toBe("true");
    expect(store["dfir.attackPathOosHidden"]).toBe("1");
    api.paintAttackPathOos();
    expect(p.box.dataset.apOosHidden).toBe("1");
    api.toggleAttackPathOosHidden();
    expect(p.box.dataset.apOosHidden).toBe("");
  });

  it("keeps the choice in memory when storage is blocked", () => {
    const { api, p } = load({ storageThrows: true });
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example"]));
    api.toggleAttackPathOosHidden();
    api.paintAttackPathOos();
    expect(p.box.dataset.apOosHidden).toBe("1");
  });
});

describe("apNamedHost prefers the full name when two hosts share a short name (#3436)", () => {
  const ap = loadDashboardModule<AttackPathApi>("dashboard-attack-path.js", [
    "dashboard-escape.js",
    "dashboard-text.js",
    "dashboard-fragments.js",
  ]);
  const hosts = ["srv.a.example", "srv.b.example", "DC01"];
  const step = (desc: string) => ({ title: "Lateral Movement", desc, group: "move" });

  it("places a move on the host it names in full", () => {
    expect(ap.apNamedHost(step("PsExec to srv.b.example."), hosts)).toBe("srv.b.example");
    expect(ap.apNamedHost(step("PsExec to srv.a.example."), hosts)).toBe("srv.a.example");
  });

  it("an ambiguous short name names neither; an unambiguous one still matches", () => {
    expect(ap.apNamedHost(step("PsExec to srv."), hosts)).toBe("");
    expect(ap.apNamedHost(step("PsExec to DC01."), hosts)).toBe("DC01");
  });
});

describe("the renderer draws the toggle hidden, beside the tab list (#3436)", () => {
  const ap = loadDashboardModule<AttackPathApi>("dashboard-attack-path.js", [
    "dashboard-escape.js",
    "dashboard-text.js",
    "dashboard-fragments.js",
  ]);
  it("emits one hidden button after the tablist", () => {
    const html = ap.attackPathHtml(
      "1. **Execution (T1059)** — May 16 08:00: Script ran.\n2. **Discovery (T1087)** — May 16 08:05: Net commands.",
      [],
      "steps",
    );
    const tabsEnd = html.indexOf("</div>", html.indexOf('class="ap-tabs"'));
    const btn = html.indexOf('data-act="attackPathOosHide"');
    expect(btn).toBeGreaterThan(tabsEnd);
    expect(html).toMatch(/class="ap-oos-btn"[^>]*hidden/);
  });
});

describe("a host name never matches inside a longer one (#3436 review)", () => {
  const ap = loadDashboardModule<AttackPathApi>("dashboard-attack-path.js", [
    "dashboard-escape.js",
    "dashboard-text.js",
    "dashboard-fragments.js",
  ]);
  it("a move to srv.a.example is placed there, not on a.example", () => {
    const hosts = ["srv.a.example", "a.example"];
    expect(
      ap.apNamedHost({ title: "Lateral Movement", desc: "PsExec to srv.a.example.", group: "move" }, hosts),
    ).toBe("srv.a.example");
    const ev = (id: string, ts: string, asset: string) => ({ id, timestamp: ts, asset, severity: "High" });
    const html = ap.attackPathHtml(
      "1. **Execution (T1059)** — May 16 08:00: Script ran on a.example.\n2. **Lateral Movement (T1021)** — May 16 08:22: PsExec to srv.a.example.",
      [ev("e1", "2026-05-16T08:00:00Z", "a.example"), ev("e2", "2026-05-16T08:22:00Z", "srv.a.example")],
      "steps",
    );
    expect(html).toContain('<span class="ap-host">→ srv.a.example</span>');
  });
});
