// #3341: bulk "Different hosts — all" and "Same host — merge all" in the Duplicate Hosts panel.
//
// Merge-all must never merge a pair whose host name appears in another pending pair: the merge
// store is keyed by the merged-away name, so merging `web` into two full names keeps only the
// last one and folds one machine's evidence into the wrong host (#3141). Those pairs stay listed
// for a per-pair decision, and the panel says how many it left.
import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Pair {
  canonical: string;
  other: string;
  reason: string;
}

interface Api {
  renderHostDuplicates(pending: unknown[], dismissed?: unknown[]): string;
  loadHostDuplicates(caseId: string): Promise<void>;
}

const a: Pair = { canonical: "ws-01.example.test", other: "ws-01", reason: "shortname-fqdn" };
const b: Pair = { canonical: "ws-02.example.test", other: "ws-02", reason: "shortname-fqdn" };
const net: Pair = { canonical: "ws-03.example.test", other: "10.0.0.5", reason: "network-identity" };
// One short name against two full names — the ambiguous shape.
const webA: Pair = { canonical: "web.a.example.test", other: "web", reason: "shortname-fqdn" };
const webB: Pair = { canonical: "web.b.example.test", other: "web", reason: "shortname-fqdn" };

const render = loadDashboardModule<Api>("dashboard-host-duplicates.js", [
  "dashboard-escape.js",
  "dashboard-time.js",
]).renderHostDuplicates;

describe("host duplicates bulk buttons — rendering (#3341)", () => {
  it("offers neither bulk button for a single pair", () => {
    const html = render([a]);
    expect(html).not.toContain("data-hd-all");
  });

  it("offers both bulk buttons, with counts, for two or more pairs", () => {
    const html = render([a, b, net]);
    expect(html).toContain('data-hd-all="dismiss"');
    expect(html).toContain("Different hosts — all (3)");
    expect(html).toContain('data-hd-all="merge"');
    expect(html).toContain("Same host — merge all (3)");
  });

  it("leaves pairs that share a host name out of merge-all and says how many", () => {
    const html = render([a, b, webA, webB]);
    expect(html).toContain("Same host — merge all (2)");
    expect(html).toContain("Different hosts — all (4)");
    expect(html).toMatch(/2 pairs[^<]*left for you/);
  });

  it("offers no merge-all when every pair shares a host name, but still dismiss-all", () => {
    const html = render([webA, webB]);
    expect(html).not.toContain('data-hd-all="merge"');
    expect(html).toContain("Different hosts — all (2)");
    expect(html).toMatch(/2 pairs[^<]*left for you/);
  });

  it("matches shared host names case-insensitively", () => {
    const html = render([a, b, webA, { ...webB, other: "WEB" }]);
    expect(html).toContain("Same host — merge all (2)");
  });
});

interface Call {
  url: string;
  method: string;
  body: Pair | null;
}

function harness(opts: { pending: Pair[]; confirm?: boolean; failAt?: number }) {
  const body: {
    innerHTML: string;
    dataset: Record<string, string>;
    onClick: ((evt: unknown) => void) | null;
    addEventListener: (type: string, fn: (evt: unknown) => void) => void;
  } = {
    innerHTML: "",
    dataset: {},
    onClick: null,
    addEventListener(_type, fn) {
      body.onClick = fn;
    },
  };
  const elements: Record<string, unknown> = {
    hostDuplicatesBody: body,
    "sec-host-duplicates": { dataset: {} },
    hostDuplicatesBadge: { style: { display: "" }, textContent: "" },
    caseId: { value: "case-1" },
  };
  const calls: Call[] = [];
  const confirms: string[] = [];
  const kicked: string[] = [];
  let left = [...opts.pending];
  let posts = 0;
  const answer = (ok: boolean, payload: unknown) =>
    Promise.resolve({ ok, status: ok ? 200 : 500, json: () => Promise.resolve(payload) });
  const api = loadDashboardModule<Api>(
    "dashboard-host-duplicates.js",
    ["dashboard-escape.js", "dashboard-time.js"],
    {
      document: { getElementById: (id: string) => elements[id] ?? null },
      applySectionsVis: () => {},
      SECTIONS_VIS_KEY: "sections-vis",
      refreshAiState: (id: string) => kicked.push(id),
      confirm: (q: string) => {
        confirms.push(q);
        return opts.confirm ?? true;
      },
      fetch: (url: string, init?: { method?: string; body?: string }) => {
        const method = init?.method ?? "GET";
        const sent = init?.body ? (JSON.parse(init.body) as Pair) : null;
        calls.push({ url, method, body: sent });
        if (method === "GET" && url.endsWith("/dismissed")) return answer(true, { dismissed: [] });
        if (method === "GET") return answer(true, { pending: left });
        posts++;
        if (opts.failAt === posts) return answer(false, { error: "boom" });
        left = left.filter((p) => !(sent && p.canonical === sent.canonical && p.other === sent.other));
        return answer(true, { pending: left });
      },
    },
  );
  const clickAll = (which: "merge" | "dismiss") => {
    const button = {
      hasAttribute: (name: string) => name === "data-hd-all",
      getAttribute: (name: string) => (name === "data-hd-all" ? which : null),
    };
    body.onClick?.({ target: { closest: () => button } });
  };
  const posted = () => calls.filter((c) => c.method === "POST");
  return { api, body, calls, confirms, kicked, clickAll, posted };
}

const settle = () => new Promise((r) => setTimeout(r, 20));

describe("host duplicates bulk buttons — actions (#3341)", () => {
  it("dismiss-all asks once with the count, then dismisses every pair in turn", async () => {
    const h = harness({ pending: [a, b, net] });
    await h.api.loadHostDuplicates("case-1");
    h.clickAll("dismiss");
    await settle();
    expect(h.confirms).toHaveLength(1);
    expect(h.confirms[0]).toContain("3");
    expect(h.posted().map((c) => c.url)).toEqual(Array(3).fill("/cases/case-1/host-duplicates/dismiss"));
    expect(h.posted().map((c) => c.body?.other)).toEqual(["ws-01", "ws-02", "10.0.0.5"]);
    expect(h.body.innerHTML).not.toContain("ws-01.example.test");
    expect(h.kicked).toEqual(["case-1"]);
  });

  it("merge-all merges only the unambiguous pairs and leaves the shared short name listed", async () => {
    const h = harness({ pending: [a, webA, b, webB] });
    await h.api.loadHostDuplicates("case-1");
    h.clickAll("merge");
    await settle();
    expect(h.confirms).toHaveLength(1);
    expect(h.confirms[0]).toContain("2");
    expect(h.posted().map((c) => c.url)).toEqual(Array(2).fill("/cases/case-1/host-duplicates/merge"));
    expect(h.posted().map((c) => c.body?.other)).toEqual(["ws-01", "ws-02"]);
    expect(h.body.innerHTML).toContain("web.a.example.test");
    expect(h.body.innerHTML).toContain("web.b.example.test");
    expect(h.kicked).toEqual(["case-1"]);
  });

  it("sends nothing when the analyst declines", async () => {
    const h = harness({ pending: [a, b], confirm: false });
    await h.api.loadHostDuplicates("case-1");
    h.clickAll("merge");
    await settle();
    expect(h.posted()).toEqual([]);
  });

  it("sends the requests one at a time, never in parallel", async () => {
    const h = harness({ pending: [a, b, net] });
    await h.api.loadHostDuplicates("case-1");
    h.clickAll("dismiss");
    // Before any answer settles, only the first request may be out.
    expect(h.posted()).toHaveLength(1);
    await settle();
    expect(h.posted()).toHaveLength(3);
  });

  it("stops at the first failed answer and repaints what is still pending", async () => {
    const h = harness({ pending: [a, b, net], failAt: 2 });
    await h.api.loadHostDuplicates("case-1");
    h.clickAll("dismiss");
    await settle();
    expect(h.posted()).toHaveLength(2);
    expect(h.body.innerHTML).not.toContain("ws-01.example.test");
    expect(h.body.innerHTML).toContain("ws-02.example.test");
    expect(h.body.innerHTML).toContain("10.0.0.5");
  });
});
