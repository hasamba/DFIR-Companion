import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface HostScopeApi {
  renderHostScope(ledger: unknown): string;
  setHostScopeFilter(status: string): void;
}

const panel = loadDashboardModule<HostScopeApi>("dashboard-host-scope.js", ["dashboard-escape.js"]);

function host(over: Record<string, unknown> = {}) {
  return {
    name: "ws-099",
    presence: "referenced",
    derivedStatus: "unknown",
    effectiveStatus: "unknown",
    eligibility: { eligible: false, criteria: [] },
    sources: [],
    firstSeen: "",
    lastSeen: "",
    eventCount: 0,
    referencedBy: ["srv-file01"],
    gap: "named by 1 collected host but never collected",
    fingerprint: "",
    ...over,
  };
}

function ledger(over: Record<string, unknown> = {}) {
  return {
    hosts: [host()],
    counts: { unknown: 1, suspected: 0, confirmed: 0, cleared: 0, "out-of-scope": 0 },
    referencedNeverCollected: 1,
    fleet: null,
    nearDuplicates: [],
    ...over,
  };
}

describe("host scope panel", () => {
  it("puts the gap list above the host table", () => {
    const html = panel.renderHostScope(ledger());
    expect(html.indexOf("Scope gaps")).toBeLessThan(html.indexOf("<h3>Hosts</h3>"));
    expect(html).toContain("never collected");
  });

  it("omits the fleet figure when there is no snapshot", () => {
    expect(panel.renderHostScope(ledger())).not.toContain("enrolled endpoints");
  });

  it("shows the fleet figure with both denominators when a snapshot exists", () => {
    const html = panel.renderHostScope(
      ledger({ fleet: { enrolled: 5000, collected: 4200, snapshotAt: "2026-08-12T00:00:00Z" } }),
    );
    expect(html).toContain("4,200");
    expect(html).toContain("5,000");
    expect(html).toContain("2026-08-12");
  });

  // #3419: the reason is on the row itself — the gap list loses it the moment the analyst reopens.
  it("puts the stale reason on the review badge", () => {
    const html = panel.renderHostScope(
      ledger({
        hosts: [
          host({
            name: "ws-042",
            presence: "collected",
            stale: "the case's <scope> changed",
            gap: undefined,
          }),
        ],
      }),
    );
    expect(html).toContain('class="hs-stale" title="Needs review: the case&#39;s &lt;scope&gt; changed"');
  });

  // #3419: an out-of-scope host a finding links to is not stale, yet Hide out-of-scope keeps it shown.
  it("says when a finding keeps an out-of-scope host visible", () => {
    const linked = host({
      name: "ws-042",
      presence: "collected",
      derivedStatus: "confirmed",
      effectiveStatus: "out-of-scope",
      gap: undefined,
    });
    expect(panel.renderHostScope(ledger({ hosts: [linked] }))).toContain('class="hs-stale hs-kept"');
    const quiet = { ...linked, derivedStatus: "unknown" };
    expect(panel.renderHostScope(ledger({ hosts: [quiet] }))).not.toContain("hs-kept");
  });

  it("ranks a stale clearance above an uncollected host", () => {
    const html = panel.renderHostScope(
      ledger({
        hosts: [
          host(),
          host({ name: "ws-042", presence: "collected", stale: "evidence changed", gap: undefined }),
        ],
      }),
    );
    expect(html.indexOf("ws-042")).toBeLessThan(html.indexOf("ws-099"));
  });

  it("warns about possible duplicate hosts instead of merging them", () => {
    const html = panel.renderHostScope(
      ledger({
        nearDuplicates: [{ canonical: "ws-099.corp.local", other: "ws-099", reason: "shortname-fqdn" }],
      }),
    );
    expect(html).toContain("may be the same host");
  });

  it("escapes a hostile host name", () => {
    const html = panel.renderHostScope(ledger({ hosts: [host({ name: "<img src=x onerror=alert(1)>" })] }));
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;img");
  });

  it("offers clearance actions, so a decision can actually be recorded from the UI", () => {
    const html = panel.renderHostScope(ledger());
    expect(html).toContain('data-hs-action="cleared"');
    expect(html).toContain('data-hs-action="out-of-scope"');
    expect(html).toContain('data-hs-host="ws-099"');
  });

  it("uses data attributes rather than inline handlers, which the CSP forbids", () => {
    const html = panel.renderHostScope(ledger());
    expect(html).not.toMatch(/\son(click|change|load)=/i);
  });

  it("offers reopen only once a decision exists, and hides the action already taken", () => {
    const decided = ledger({
      hosts: [
        host({
          effectiveStatus: "cleared",
          decision: { to: "cleared", analyst: "a.analyst@example.invalid", reason: "covered" },
        }),
      ],
    });
    const html = panel.renderHostScope(decided);
    expect(html).toContain('data-hs-action="unknown"');
    expect(html).not.toContain('data-hs-action="cleared"');
  });

  it("does not offer reopen on a host that was already reopened", () => {
    // The decision exists but asserts nothing — clicking reopen again would append a duplicate
    // no-op to an append-only audit log.
    const reopened = ledger({
      hosts: [
        host({
          effectiveStatus: "suspected",
          decision: { to: "unknown", analyst: "a.analyst@example.invalid", reason: "" },
        }),
      ],
    });
    const html = panel.renderHostScope(reopened);
    expect(html).not.toContain('data-hs-action="unknown"');
    expect(html).toContain('data-hs-action="cleared"');
  });

  it("offers reopen on a manual escalation too, so no decision is stranded", () => {
    for (const to of ["suspected", "confirmed"]) {
      const escalated = ledger({
        hosts: [
          host({
            effectiveStatus: to,
            decision: { to, analyst: "a.analyst@example.invalid", reason: "" },
          }),
        ],
      });
      const html = panel.renderHostScope(escalated);
      expect(html, `${to} must be retractable`).toContain('data-hs-action="unknown"');
    }
  });

  it("escapes a hostile host name inside the action attributes too", () => {
    const html = panel.renderHostScope(ledger({ hosts: [host({ name: '" onclick="alert(1)' })] }));
    expect(html).not.toContain('" onclick="alert(1)"');
    expect(html).toContain("&quot;");
  });

  it("never calls a cleared host clean", () => {
    const html = panel.renderHostScope(
      ledger({ counts: { unknown: 0, suspected: 0, confirmed: 0, cleared: 4, "out-of-scope": 0 } }),
    );
    expect(html.toLowerCase()).not.toContain("clean");
  });
});

// The decision write is append-only and quoted in the report, so a decision that never landed must
// surface as an error the click handler can show — not a silent `false` nobody consumed.
interface HostScopeDecisionApi {
  decideHostScope(caseId: string, host: string, to: string, reason: string): Promise<boolean>;
}

function panelWithFetch(fetchStub: unknown) {
  return loadDashboardModule<HostScopeDecisionApi>("dashboard-host-scope.js", ["dashboard-escape.js"], {
    fetch: fetchStub,
    document: { getElementById: () => null }, // paintHostScope no-ops without the panel element
  });
}

describe("recording a host-scope decision", () => {
  it("throws the server's own error when the decision is rejected", async () => {
    const p = panelWithFetch(async () => ({
      ok: false,
      status: 400,
      json: async () => ({ error: "a reason is required" }),
    }));
    await expect(p.decideHostScope("c1", "ws-099", "cleared", "")).rejects.toThrow("a reason is required");
  });

  it("falls back to the HTTP status when the error body is unreadable", async () => {
    const p = panelWithFetch(async () => ({
      ok: false,
      status: 502,
      json: async () => {
        throw new Error("not json");
      },
    }));
    await expect(p.decideHostScope("c1", "ws-099", "out-of-scope", "why")).rejects.toThrow("HTTP 502");
  });

  it("resolves true when the decision lands", async () => {
    const p = panelWithFetch(async () => ({
      ok: true,
      status: 200,
      json: async () => ledger(),
    }));
    await expect(p.decideHostScope("c1", "ws-099", "cleared", "covered")).resolves.toBe(true);
  });

  // #3469: the Now story leaves out-of-scope hosts out, so a recorded decision refreshes it — for the
  // open case only, and never for a refused decision.
  it("refreshes the Now panel for the open case when a decision lands, not when it is refused", async () => {
    const refreshed: string[] = [];
    const make = (ok: boolean, active: string) =>
      loadDashboardModule<HostScopeDecisionApi>("dashboard-host-scope.js", ["dashboard-escape.js"], {
        fetch: async () => ({
          ok,
          status: ok ? 200 : 400,
          json: async () => (ok ? ledger() : { error: "no" }),
        }),
        document: { getElementById: () => null },
        activeCaseId: active,
        loadCockpit: (caseId: string) => refreshed.push(caseId),
      });
    await make(true, "c1").decideHostScope("c1", "ws-099", "out-of-scope", "test machine");
    expect(refreshed).toEqual(["c1"]);
    await make(true, "c2").decideHostScope("c1", "ws-099", "out-of-scope", "test machine");
    await make(false, "c1")
      .decideHostScope("c1", "ws-099", "out-of-scope", "x")
      .catch(() => {});
    expect(refreshed).toEqual(["c1"]);
  });
});

// The ledger read is raced by case switches, and the per-case resets in dashboard-case-connect.js
// never touch this module's state — so a stale response must not overwrite the newer case's
// ledger, and the LATEST load's failure must clear and repaint rather than leave the PREVIOUS
// case's clearance board ("Cleared"/"Confirmed" for the wrong case) on a surface analysts use for
// scoping calls. Same generation-token contract as loadAssetGraph, pinned the same way.
interface HostScopeLoadApi {
  loadHostScope(caseId: string): Promise<void>;
  decideHostScope(caseId: string, host: string, to: string, reason: string): Promise<boolean>;
  initHostScope(): void;
}

interface PendingFetch {
  url: string;
  resolve(response: unknown): void;
  reject(reason: unknown): void;
  init?: { body?: string };
}

// A fetch stub whose responses are settled BY THE TEST, in the order the test chooses — the whole
// point is answering request A after request B.
function deferredFetch() {
  const pending: PendingFetch[] = [];
  const fetch = (url: string, init?: { body?: string }) =>
    new Promise((resolve, reject) => {
      pending.push({ url, resolve, reject, init });
    });
  return { pending, fetch };
}

// One macrotask turn, so every already-settled promise chain runs to completion.
const drain = () => new Promise((r) => setImmediate(r));

// The panel body the module paints into: enough element for paintHostScope (innerHTML, the
// bind-once dataset flag, the delegated listener) and for the failure writes.
function panelWithBody(fetchStub: unknown) {
  const body = { innerHTML: "", dataset: {} as Record<string, string>, addEventListener: () => {} };
  const p = loadDashboardModule<HostScopeLoadApi>("dashboard-host-scope.js", ["dashboard-escape.js"], {
    fetch: fetchStub,
    document: { getElementById: (id: string) => (id === "hostScopeBody" ? body : null) },
  });
  return { p, body };
}

function okLedger(name: string) {
  return { ok: true, status: 200, json: async () => ledger({ hosts: [host({ name })] }) };
}

describe("loading the host-scope ledger under case switches", () => {
  it("ignores a stale load's late success — the newer case's board survives", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    void p.loadHostScope("case-b");
    pending[1].resolve(okLedger("host-b"));
    await drain();
    expect(body.innerHTML).toContain("host-b");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    expect(body.innerHTML).toContain("host-b");
    expect(body.innerHTML).not.toContain("host-a");
  });

  it("ignores a stale load's late failure — the newer case's board survives", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    void p.loadHostScope("case-b");
    pending[1].resolve(okLedger("host-b"));
    await drain();
    pending[0].resolve({ ok: false, status: 500, json: async () => ({ error: "boom" }) });
    await drain();
    expect(body.innerHTML).toContain("host-b");
    expect(body.innerHTML).not.toContain("unavailable");
  });

  it("clears the previous case's board when the new case's read fails, and says why", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    expect(body.innerHTML).toContain("host-a");
    void p.loadHostScope("case-b");
    // The 500 routes/hostScope.ts produces on a corrupt ledger file carries the error message —
    // fail-loud by design, and the panel must not silence it at the last hop.
    pending[1].resolve({ ok: false, status: 500, json: async () => ({ error: "scope ledger corrupt" }) });
    await drain();
    expect(body.innerHTML).toContain("Host scope unavailable: scope ledger corrupt");
    expect(body.innerHTML).not.toContain("host-a");
  });

  it("falls back to the HTTP status when the failure body is unreadable", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve({
      ok: false,
      status: 502,
      json: async () => {
        throw new Error("not json");
      },
    });
    await drain();
    expect(body.innerHTML).toContain("Host scope unavailable: HTTP 502");
  });

  it("clears the previous case's board on a network-level rejection too", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    void p.loadHostScope("case-b");
    pending[1].reject(new Error("ECONNREFUSED"));
    await drain();
    expect(body.innerHTML).toContain("Host scope could not be loaded.");
    expect(body.innerHTML).not.toContain("host-a");
  });

  it("renders the default empty state when the store is not configured (501)", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve({ ok: false, status: 501, json: async () => ({ error: "not configured" }) });
    await drain();
    expect(body.innerHTML).toContain("No scope data.");
    expect(body.innerHTML).not.toContain("unavailable");
  });

  it("a decision's late response does not resurrect the previous case's board after a switch", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    expect(body.innerHTML).toContain("host-a");
    // A clearance decision for case A is still in flight when the analyst switches to case B.
    const decided = p.decideHostScope("case-a", "host-a", "cleared", "covered");
    void p.loadHostScope("case-b");
    pending[2].resolve(okLedger("host-b"));
    await drain();
    expect(body.innerHTML).toContain("host-b");
    // The decision's response carries case A's ledger — it landed server-side (resolves true),
    // but must not repaint case B's board with the superseded case's clearance state.
    pending[1].resolve(okLedger("host-a"));
    await drain();
    await expect(decided).resolves.toBe(true);
    expect(body.innerHTML).toContain("host-b");
    expect(body.innerHTML).not.toContain("host-a");
    // A DIFFERENT-case supersession must not reconcile — reloading case A would clobber case B.
    expect(pending.length).toBe(3);
  });

  it("reconciles with a fresh load when a same-case reload supersedes a decision", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, body } = panelWithBody(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    // A decision and a SAME-case reload race; the reload's read predates the append, so its
    // ledger is the pre-decision state.
    const decided = p.decideHostScope("case-a", "host-a", "cleared", "covered");
    void p.loadHostScope("case-a");
    pending[2].resolve(okLedger("host-a"));
    await drain();
    expect(body.innerHTML).toContain("host-a");
    // The decision's post-append ledger arrives superseded: it must not paint directly, but a
    // recorded decision must not stay invisible either — a reconciling load is issued and its
    // (post-append) response is what paints.
    pending[1].resolve(okLedger("host-a-cleared"));
    await drain();
    await expect(decided).resolves.toBe(true);
    expect(pending.length).toBe(4);
    pending[3].resolve(okLedger("host-a-cleared"));
    await drain();
    expect(body.innerHTML).toContain("host-a-cleared");
  });
});

// #3344: the forensic timeline's Hide out-of-scope toggle reads the ledger this panel loads. Every
// accepted load and decision feeds it, a failed latest load clears it, a deferred load says so, and
// an accepted out-of-scope decision offers to turn the toggle on.
describe("feeding the timeline's Hide out-of-scope toggle", () => {
  function fedPanel(fetchStub: unknown, extra: Record<string, unknown> = {}) {
    const fed: Array<[string, unknown]> = [];
    const offers: Array<[string, string]> = [];
    const deferred: string[] = [];
    const body = { innerHTML: "", dataset: {} as Record<string, string>, addEventListener: () => {} };
    const p = loadDashboardModule<HostScopeLoadApi>("dashboard-host-scope.js", ["dashboard-escape.js"], {
      fetch: fetchStub,
      document: { getElementById: (id: string) => (id === "hostScopeBody" ? body : null) },
      setOutOfScopeHosts: (caseId: string, ledger: unknown) => fed.push([caseId, ledger]),
      offerHideOutOfScope: (caseId: string, host: string) => offers.push([caseId, host]),
      outOfScopeDeferred: (caseId: string) => deferred.push(caseId),
      ...extra,
    });
    return { p, fed, offers, deferred };
  }

  it("feeds each accepted load, and null on a failed latest load", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, fed } = fedPanel(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    expect(fed.map(([c]) => c)).toEqual(["case-a"]);
    expect(JSON.stringify(fed[0][1])).toContain("host-a");
    void p.loadHostScope("case-a");
    pending[1].resolve({ ok: false, status: 500, json: async () => ({ error: "corrupt" }) });
    await drain();
    expect(fed[1]).toEqual(["case-a", null]);
    void p.loadHostScope("case-a");
    pending[2].reject(new Error("offline"));
    await drain();
    expect(fed[2]).toEqual(["case-a", null]);
  });

  it("feeds an accepted decision and offers the toggle only after an out-of-scope one", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, fed, offers } = fedPanel(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    const cleared = p.decideHostScope("case-a", "host-a", "cleared", "covered");
    pending[1].resolve(okLedger("host-a"));
    await cleared;
    expect(fed).toHaveLength(2);
    expect(offers).toEqual([]);
    const oos = p.decideHostScope("case-a", "host-a", "out-of-scope", "decommissioned");
    pending[2].resolve(okLedger("host-a"));
    await oos;
    expect(fed).toHaveLength(3);
    expect(offers).toEqual([["case-a", "host-a"]]);
  });

  it("a superseded decision feeds nothing and offers nothing", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, fed, offers } = fedPanel(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    const decided = p.decideHostScope("case-a", "host-a", "out-of-scope", "why");
    void p.loadHostScope("case-b");
    pending[2].resolve(okLedger("host-b"));
    await drain();
    pending[1].resolve(okLedger("host-a"));
    await decided;
    expect(fed.map(([c]) => c)).toEqual(["case-a", "case-b"]);
    expect(offers).toEqual([]);
  });

  it("overlapping decisions answered out of order converge on a fresh load, not the older answer", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, fed, offers } = fedPanel(fetch);
    const body = () => (fed.at(-1)?.[1] as { hosts: Array<{ name: string }> } | null)?.hosts[0]?.name;
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    const marked = p.decideHostScope("case-a", "host-a", "out-of-scope", "decommissioned");
    const reopened = p.decideHostScope("case-a", "host-a", "unknown", "");
    // The reopen answers first while the out-of-scope decision is still out: not applied.
    pending[2].resolve(okLedger("reopened"));
    await reopened;
    expect(fed).toHaveLength(1);
    // The older out-of-scope answer arrives last: not applied either, and no offer from it.
    pending[1].resolve(okLedger("marked"));
    await marked;
    expect(fed).toHaveLength(1);
    expect(offers).toEqual([]);
    // A fresh load reads the persisted ledger and feeds the panel and the timeline.
    expect(pending).toHaveLength(4);
    expect(pending[3].url).toBe("/cases/case-a/host-scope");
    pending[3].resolve(okLedger("reopened"));
    await drain();
    expect(body()).toBe("reopened");
  });

  it("a rejected decision overlapping another still reconciles once both settle", async () => {
    const { pending, fetch } = deferredFetch();
    const { p, fed } = fedPanel(fetch);
    void p.loadHostScope("case-a");
    pending[0].resolve(okLedger("host-a"));
    await drain();
    const first = p.decideHostScope("case-a", "host-a", "out-of-scope", "why");
    const second = p.decideHostScope("case-a", "host-a", "cleared", "");
    pending[1].resolve(okLedger("marked"));
    await first;
    pending[2].resolve({ ok: false, status: 400, json: async () => ({ error: "a reason is required" }) });
    await expect(second).rejects.toThrow("a reason is required");
    expect(fed).toHaveLength(1);
    expect(pending).toHaveLength(4);
  });

  it("tells the toggle when the hidden panel defers its load (#2854)", async () => {
    const { fetch, pending } = deferredFetch();
    const { p, fed, deferred } = fedPanel(fetch, { DfirPanelDefer: { skip: () => true } });
    await p.loadHostScope("case-a");
    expect(pending).toHaveLength(0);
    expect(deferred).toEqual(["case-a"]);
    expect(fed).toEqual([]);
  });
});

// #3343: the toolbar search box and exclude chips are the page's GLOBAL filter, and this panel
// ignored both — a hostname search narrowed every event panel but left Scope & Clearance showing
// the whole fleet. A stub view stands in for js/dashboard-timeline-view.js.
interface FilteredHostScopeApi extends HostScopeApi, HostScopeLoadApi {
  repaintHostScope(): void;
}

function filteredPanel(filter: { search?: string; exclude?: string[] }, extra: Record<string, unknown> = {}) {
  const view = {
    search: () => filter.search || "",
    excludeTerms: () => filter.exclude || [],
  };
  return loadDashboardModule<FilteredHostScopeApi>("dashboard-host-scope.js", ["dashboard-escape.js"], {
    DfirTimelineView: view,
    ...extra,
  });
}

function fleet() {
  return ledger({
    hosts: [
      host({ name: "ws-001", presence: "collected", gap: undefined, referencedBy: [] }),
      host({ name: "ws-002", presence: "collected", gap: undefined, referencedBy: [] }),
      host({
        name: "srv-db01",
        referencedBy: ["ws-001"],
        gap: "named by 1 collected host but never collected",
      }),
      host({
        name: "srv-app02",
        referencedBy: ["ws-002"],
        gap: "named by 1 collected host but never collected",
      }),
    ],
    counts: { unknown: 4, suspected: 0, confirmed: 0, cleared: 0, "out-of-scope": 0 },
  });
}

function tableOf(html: string) {
  return html.slice(html.indexOf("<h3>Hosts</h3>"));
}
function gapsOfHtml(html: string) {
  return html.slice(html.indexOf("Scope gaps"), html.indexOf("<h3>Hosts</h3>"));
}

describe("the toolbar search and exclude terms narrow the panel (#3343)", () => {
  it("lists only hosts whose name contains the search term", () => {
    const html = filteredPanel({ search: "ws-001" }).renderHostScope(fleet());
    expect(tableOf(html)).toContain("ws-001");
    expect(tableOf(html)).not.toContain("ws-002");
    expect(tableOf(html)).not.toContain("srv-app02");
  });

  it("matches the search case-insensitively against upper-case host names", () => {
    const html = filteredPanel({ search: "ws-upper" }).renderHostScope(
      ledger({ hosts: [host({ name: "WS-UPPER" })] }),
    );
    expect(tableOf(html)).toContain("WS-UPPER");
  });

  it("narrows the gap list the same way, and finds an uncollected host by the host that named it", () => {
    const html = filteredPanel({ search: "srv-db01" }).renderHostScope(fleet());
    expect(gapsOfHtml(html)).toContain("srv-db01");
    expect(gapsOfHtml(html)).not.toContain("srv-app02");
    const byReferrer = filteredPanel({ search: "ws-002" }).renderHostScope(fleet());
    expect(gapsOfHtml(byReferrer)).toContain("srv-app02");
    expect(gapsOfHtml(byReferrer)).not.toContain("srv-db01");
  });

  it("hides hosts matching an exclude term", () => {
    const html = filteredPanel({ exclude: ["srv-"] }).renderHostScope(fleet());
    expect(html).not.toContain("srv-db01");
    expect(html).not.toContain("srv-app02");
    expect(tableOf(html)).toContain("ws-001");
  });

  it("says how many hosts the filter hides, and says so when none match", () => {
    const html = filteredPanel({ search: "ws-" }).renderHostScope(fleet());
    expect(tableOf(html)).toContain("2 of 4 hosts");
    const none = filteredPanel({ search: "nothing-like-this" }).renderHostScope(fleet());
    expect(tableOf(none)).toContain("No hosts match the current filter");
    expect(gapsOfHtml(none)).toContain("No scope gaps match the current filter");
  });

  it("keeps the status board counts case-wide", () => {
    const html = filteredPanel({ search: "ws-001" }).renderHostScope(fleet());
    const board = html.slice(0, html.indexOf("Scope gaps"));
    expect(board).toMatch(/data-hs-filter="all"[^>]*><span class="hs-stat-n">4</);
  });

  it("renders exactly as before when no filter is active", () => {
    expect(filteredPanel({}).renderHostScope(fleet())).toBe(panel.renderHostScope(fleet()));
    expect(filteredPanel({}).renderHostScope(fleet())).not.toContain(" of 4 hosts");
  });

  it("repaints the loaded ledger with the current filter", async () => {
    const filter: { search?: string } = {};
    const body = { innerHTML: "", dataset: {} as Record<string, string>, addEventListener: () => {} };
    const p = filteredPanel(filter, {
      fetch: async () => ({ ok: true, status: 200, json: async () => fleet() }),
      document: { getElementById: (id: string) => (id === "hostScopeBody" ? body : null) },
    });
    await p.loadHostScope("case-a");
    expect(body.innerHTML).toContain("ws-002");
    filter.search = "ws-001";
    p.repaintHostScope();
    expect(tableOf(body.innerHTML)).not.toContain("ws-002");
  });
});

// The body says "Loading scope…" until the first answer, and "Not loaded" when the case load is
// stopped before this panel's turn — never a bare "—" that reads as an empty or broken panel.
describe("the Scope panel's placeholder", () => {
  const STOPPED = "Not loaded — the case load was stopped. Open a case to load this panel.";
  function withReset() {
    let html = `<p class="hs-empty">Loading scope…</p>`;
    const body = {
      get innerHTML() {
        return html;
      },
      set innerHTML(v: string) {
        html = v;
      },
      get textContent() {
        return html.replace(/<[^>]+>/g, "");
      },
      dataset: {} as Record<string, string>,
      addEventListener: () => {},
    };
    const resets: Array<(c: string | null) => void> = [];
    const p = loadDashboardModule<HostScopeLoadApi>("dashboard-host-scope.js", ["dashboard-escape.js"], {
      fetch: () => new Promise(() => {}),
      document: { getElementById: (id: string) => (id === "hostScopeBody" ? body : null) },
      DfirPanelDefer: {
        skip: () => false,
        stoppedText: STOPPED,
        onReset: (fn: (c: string | null) => void) => {
          if (!resets.includes(fn)) resets.push(fn);
        },
      },
    });
    return { p, body, resets };
  }

  it("ships as Loading scope… in the page", () => {
    const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    expect(html).toContain('<div id="hostScopeBody"><p class="hs-empty">Loading scope…</p></div>');
  });

  it("says Not loaded when the case load stops before an answer, and Loading again on the next open", () => {
    const { p, body, resets } = withReset();
    void p.loadHostScope("c1");
    expect(resets).toHaveLength(1);
    resets[0](null);
    expect(body.textContent).toBe(STOPPED);
    resets[0]("c2");
    expect(body.textContent).toBe("Loading scope…");
  });

  // #3480: a page's first case load stopped before this panel's turn never calls loadHostScope, so the
  // page's load-time initHostScope must register the reset listener.
  it("says Not loaded when the first case load stops before the panel's turn (#3480)", () => {
    const { p, body, resets } = withReset();
    expect(resets).toHaveLength(0); // nothing registers at module load
    p.initHostScope();
    expect(resets).toHaveLength(1);
    resets[0](null);
    expect(body.textContent).toBe(STOPPED);
    resets[0]("c2");
    expect(body.textContent).toBe("Loading scope…");
  });

  it("registers the reset listener only once across initHostScope and loadHostScope (#3480)", () => {
    const { p, resets } = withReset();
    p.initHostScope();
    void p.loadHostScope("c1");
    expect(resets).toHaveLength(1);
  });

  it("never overwrites a painted board on reset", () => {
    const { p, body, resets } = withReset();
    void p.loadHostScope("c1");
    body.innerHTML = "<h3>Hosts</h3>";
    resets[0](null);
    expect(body.innerHTML).toBe("<h3>Hosts</h3>");
  });
});

// #3443: on a big case a decision takes a while. The pressed host shows "Saving…" until the board
// reflects the decision, and a second press meanwhile neither prompts nor records it again.
describe("pressing a host-scope action while it saves (#3443)", () => {
  interface ClickApi {
    loadHostScope(caseId: string): Promise<void>;
  }
  function clickHarness() {
    const { pending, fetch } = deferredFetch();
    let listener: ((evt: unknown) => void) | null = null;
    const body = {
      innerHTML: "",
      dataset: {} as Record<string, string>,
      addEventListener: (_t: string, fn: (evt: unknown) => void) => (listener = fn),
    };
    const caseEl = { value: "case-a" };
    const prompts: string[] = [];
    const alerts: string[] = [];
    let answer: string | null = "decommissioned";
    const p = loadDashboardModule<ClickApi>("dashboard-host-scope.js", ["dashboard-escape.js"], {
      fetch,
      document: {
        getElementById: (id: string) => (id === "hostScopeBody" ? body : id === "caseId" ? caseEl : null),
      },
      prompt: (msg: string) => (prompts.push(msg), answer),
      alert: (msg: string) => alerts.push(msg),
    });
    const press = (host: string, to: string) => {
      const button = {
        getAttribute: (a: string) => (a === "data-hs-host" ? host : a === "data-hs-action" ? to : null),
      };
      listener!({ target: { closest: (sel: string) => (sel === "[data-hs-action]" ? button : null) } });
    };
    const posts = () => pending.filter((x) => x.url.includes("/host-scope/"));
    const setAnswer = (a: string | null) => (answer = a);
    return { p, body, pending, caseEl, prompts, alerts, press, posts, setAnswer };
  }
  const twoHosts = (to?: string) => ({
    ok: true,
    status: 200,
    json: async () =>
      ledger({
        hosts: [
          host({
            name: "host-a",
            ...(to ? { effectiveStatus: to, decision: { to, analyst: "x", reason: "r" } } : {}),
          }),
          host({ name: "host-b" }),
        ],
      }),
  });
  const rowOf = (html: string, name: string) =>
    html.split("<tr").find((r) => r.startsWith(` data-host="${name}"`)) ?? "";

  async function loaded() {
    const h = clickHarness();
    void h.p.loadHostScope("case-a");
    h.pending[0].resolve(twoHosts());
    await drain();
    return h;
  }

  it("shows Saving… on the pressed host only, and a second press neither prompts nor posts", async () => {
    const h = await loaded();
    h.press("host-a", "out-of-scope");
    expect(h.prompts).toHaveLength(1);
    expect(h.posts()).toHaveLength(1);
    expect(rowOf(h.body.innerHTML, "host-a")).toContain("Saving…");
    expect(rowOf(h.body.innerHTML, "host-a")).not.toContain('data-hs-action="out-of-scope"');
    expect(rowOf(h.body.innerHTML, "host-b")).toContain('data-hs-action="out-of-scope"');
    h.press("host-a", "out-of-scope");
    expect(h.prompts).toHaveLength(1);
    expect(h.posts()).toHaveLength(1);
    h.posts()[0].resolve(twoHosts("out-of-scope"));
    await drain();
    expect(h.body.innerHTML).not.toContain("Saving…");
    expect(rowOf(h.body.innerHTML, "host-a")).toContain('data-hs-action="unknown"');
  });

  it("a cancelled or blank reason leaves nothing saving", async () => {
    const h = await loaded();
    h.setAnswer(null);
    h.press("host-a", "out-of-scope");
    h.setAnswer("  ");
    h.press("host-a", "cleared");
    expect(h.posts()).toHaveLength(0);
    expect(h.body.innerHTML).not.toContain("Saving…");
  });

  it("a refused decision says so and frees the buttons", async () => {
    const h = await loaded();
    h.press("host-a", "out-of-scope");
    h.posts()[0].resolve({ ok: false, status: 400, json: async () => ({ error: "nope" }) });
    await drain();
    expect(h.alerts.join()).toMatch(/Could not record decision for host-a: nope/);
    expect(h.body.innerHTML).not.toContain("Saving…");
  });

  it("a server error after the save is treated as unknown: the board reloads and the host stays Saving…", async () => {
    const h = await loaded();
    h.press("host-a", "out-of-scope");
    h.posts()[0].resolve({ ok: false, status: 500, json: async () => ({ error: "read failed" }) });
    await drain();
    expect(h.alerts.join()).toMatch(/may have been recorded/);
    expect(rowOf(h.body.innerHTML, "host-a")).toContain("Saving…");
    expect(h.pending.filter((x) => x.url.endsWith("/host-scope"))).toHaveLength(2);
  });

  it("an unknown outcome (no answer) reloads the board and stays Saving… until the reload paints", async () => {
    const h = await loaded();
    h.press("host-a", "out-of-scope");
    h.posts()[0].reject(new Error("network down"));
    await drain();
    expect(h.alerts.join()).toMatch(/may have been recorded/);
    expect(rowOf(h.body.innerHTML, "host-a")).toContain("Saving…");
    h.press("host-a", "out-of-scope");
    expect(h.posts()).toHaveLength(1);
    const reload = h.pending.filter((x) => x.url.endsWith("/host-scope"));
    expect(reload).toHaveLength(2);
    reload[1].resolve(twoHosts("out-of-scope"));
    await drain();
    expect(h.body.innerHTML).not.toContain("Saving…");
  });

  it("while another decision is out, the first host stays Saving… until the reconciling load paints", async () => {
    const h = await loaded();
    h.press("host-a", "out-of-scope");
    h.press("host-b", "out-of-scope");
    h.posts()[0].resolve(twoHosts("out-of-scope"));
    await drain();
    expect(rowOf(h.body.innerHTML, "host-a")).toContain("Saving…");
    h.press("host-a", "out-of-scope");
    expect(h.posts()).toHaveLength(2);
    h.posts()[1].resolve(twoHosts("out-of-scope"));
    await drain();
    const reload = h.pending.filter((x) => x.url.endsWith("/host-scope"));
    expect(reload).toHaveLength(2);
    reload[1].resolve(twoHosts("out-of-scope"));
    await drain();
    expect(h.body.innerHTML).not.toContain("Saving…");
  });

  it("a press is ignored when the board on screen belongs to another case", async () => {
    const h = await loaded();
    h.caseEl.value = "case-b";
    h.press("host-a", "out-of-scope");
    expect(h.prompts).toHaveLength(0);
    expect(h.posts()).toHaveLength(0);
  });

  // #3449: a retry after a lost answer reuses the submission id, so the server records it once.
  describe("the submission id", () => {
    const idOf = (x: PendingFetch) => JSON.parse(x.init?.body ?? "{}").submissionId as string;
    const reloads = (h: ReturnType<typeof clickHarness>) =>
      h.pending.filter((x) => x.url.endsWith("/host-scope"));
    const landed = (submissionId: string) => ({
      ok: true,
      status: 200,
      json: async () =>
        ledger({
          hosts: [
            host({
              name: "host-a",
              effectiveStatus: "suspected",
              decision: { to: "suspected", analyst: "x", reason: "", submissionId },
            }),
            host({ name: "host-b" }),
          ],
        }),
    });
    // A press whose answer is lost, then a reload that paints the board as it was.
    async function lostThenUnchanged(h: ReturnType<typeof clickHarness>, to: string) {
      h.press("host-a", to);
      h.posts()[h.posts().length - 1].reject(new Error("network down"));
      await drain();
      const r = reloads(h);
      r[r.length - 1].resolve(twoHosts());
      await drain();
    }

    it("is sent with every decision, in a shape the server accepts", async () => {
      const h = await loaded();
      h.press("host-a", "suspected");
      expect(idOf(h.posts()[0])).toMatch(/^[A-Za-z0-9_-]{8,64}$/);
    });

    it("a retry of the same action after a lost answer reuses it", async () => {
      const h = await loaded();
      await lostThenUnchanged(h, "out-of-scope");
      h.press("host-a", "out-of-scope");
      expect(h.posts()).toHaveLength(2);
      expect(idOf(h.posts()[0])).toMatch(/^[A-Za-z0-9_-]{8,64}$/);
      expect(idOf(h.posts()[1])).toBe(idOf(h.posts()[0]));
    });

    it("an answered decision retires it: the same action again gets a new one", async () => {
      const h = await loaded();
      h.press("host-a", "suspected");
      h.posts()[0].resolve(twoHosts("suspected"));
      await drain();
      h.press("host-a", "suspected");
      expect(idOf(h.posts()[1])).not.toBe(idOf(h.posts()[0]));
    });

    it("a refused decision retires it too", async () => {
      const h = await loaded();
      h.press("host-a", "suspected");
      h.posts()[0].resolve({ ok: false, status: 400, json: async () => ({ error: "nope" }) });
      await drain();
      h.press("host-a", "suspected");
      expect(idOf(h.posts()[1])).not.toBe(idOf(h.posts()[0]));
    });

    it("a reload showing the lost decision landed retires it", async () => {
      const h = await loaded();
      h.press("host-a", "suspected");
      const first = idOf(h.posts()[0]);
      h.posts()[0].reject(new Error("network down"));
      await drain();
      reloads(h)[1].resolve(landed(first));
      await drain();
      h.press("host-a", "suspected");
      expect(idOf(h.posts()[1])).not.toBe(first);
    });

    it("a different action on the host gets a new one, and so does the first action after it", async () => {
      const h = await loaded();
      await lostThenUnchanged(h, "out-of-scope");
      h.press("host-a", "suspected");
      expect(idOf(h.posts()[1])).not.toBe(idOf(h.posts()[0]));
      h.posts()[1].reject(new Error("network down"));
      await drain();
      reloads(h)[2].resolve(twoHosts());
      await drain();
      h.press("host-a", "out-of-scope");
      expect(new Set(h.posts().map(idOf)).size).toBe(3);
    });

    it("loading another case's board forgets it", async () => {
      const h = await loaded();
      await lostThenUnchanged(h, "suspected");
      void h.p.loadHostScope("case-b");
      reloads(h)[2].resolve(twoHosts());
      await drain();
      void h.p.loadHostScope("case-a");
      reloads(h)[3].resolve(twoHosts());
      await drain();
      h.press("host-a", "suspected");
      expect(idOf(h.posts()[1])).not.toBe(idOf(h.posts()[0]));
    });
  });
});

// Twenty enrolled-only hosts used to print the same reason twenty times. Hosts sharing one reason
// fold into a single collapsed row; the names stay one click away and the first few show inline.
describe("the gap list folds hosts that share a reason", () => {
  const enrolled = (name: string) =>
    host({
      name,
      presence: "enrolled-only",
      referencedBy: [],
      gap: "enrolled in the fleet but no evidence collected",
    });
  const many = () => ledger({ hosts: ["ws-005", "ws-001", "ws-004", "ws-003", "ws-002"].map(enrolled) });

  it("prints a shared reason once, with the host count", () => {
    const gaps = gapsOfHtml(panel.renderHostScope(many()));
    expect(gaps.match(/enrolled in the fleet but no evidence collected/g)).toHaveLength(1);
    expect(gaps).toContain("5 hosts");
    expect(gaps).toMatch(/<details[^>]*>/);
    expect(gaps).not.toMatch(/<details[^>]*open/);
  });

  it("previews the first three names and keeps every name inside the fold", () => {
    const gaps = gapsOfHtml(panel.renderHostScope(many()));
    const summary = gaps.slice(gaps.indexOf("<summary"), gaps.indexOf("</summary>"));
    expect(summary).toContain("ws-001");
    expect(summary).toContain("ws-003");
    expect(summary).not.toContain("ws-004");
    expect(summary).toContain("+2 more");
    for (const n of ["ws-001", "ws-002", "ws-003", "ws-004", "ws-005"]) {
      expect(gaps.slice(gaps.indexOf("</summary>"))).toContain(n);
    }
  });

  it("keeps one line per host when only one or two share a reason", () => {
    const gaps = gapsOfHtml(panel.renderHostScope(fleet()));
    expect(gaps).not.toContain("<details");
    expect(gaps.match(/never collected/g)).toHaveLength(2);
  });

  it("keeps reasons in rank order, folded groups included", () => {
    const html = panel.renderHostScope(
      ledger({ hosts: [...["ws-001", "ws-002", "ws-003"].map(enrolled), host({ name: "srv-db01" })] }),
    );
    const gaps = gapsOfHtml(html);
    expect(gaps.indexOf("srv-db01")).toBeLessThan(gaps.indexOf("enrolled in the fleet"));
  });

  it("counts only the hosts the toolbar filter leaves", () => {
    const gaps = gapsOfHtml(filteredPanel({ exclude: ["ws-005", "ws-004"] }).renderHostScope(many()));
    expect(gaps).toContain("3 hosts");
    expect(gaps).not.toContain("ws-005");
  });
});
