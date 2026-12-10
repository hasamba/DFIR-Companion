import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #640 — the chain panel used to state "linked — a real source-event reference, not a guess" and
// then show ONE event's text. Both halves can be true while the IOC value is nowhere in that text:
// aggregation collapses many records into one event and keeps the FIRST one's description, and
// `description`/`message` are truncated before storage. The analyst reads that as the tool
// attributing an address to a connection that never carried it. The panel has to say which.

interface ChainPanelApi {
  loadIocProvenanceChains(caseId: string): void;
  openIocChainPanel(caseId: string, iocId: string): void;
}

interface FakeEl {
  innerHTML: string;
  textContent: string;
  dataset: Record<string, string>;
  classList: { add(): void; remove(): void };
  value: string;
}

const drain = () => new Promise((r) => setImmediate(r));

function panel(chains: Record<string, unknown>) {
  const els = new Map<string, FakeEl>();
  const el = (id: string): FakeEl => {
    let e = els.get(id);
    if (!e) {
      e = {
        innerHTML: "",
        textContent: "",
        dataset: {},
        classList: { add() {}, remove() {} },
        value: "CASE-1",
      };
      els.set(id, e);
    }
    return e;
  };
  const api = loadDashboardModule<ChainPanelApi>("dashboard-ioc-provenance.js", ["dashboard-escape.js"], {
    activeCaseId: "CASE-1", // the loaders refuse a case that is not on screen (#1653)
    // #3503: the panel asks for one chain, ?iocId=<id>.
    fetch: async (url: string) => {
      const id = decodeURIComponent(url.split("iocId=")[1] ?? "");
      return { ok: true, status: 200, json: async () => chains[id] };
    },
    document: { getElementById: el, querySelectorAll: () => [] },
    DfirState: { lastState: () => null, lastFt: () => [] },
    DfirScope: { project: (s: unknown) => s },
    eventDeepLink: (c: string, id: string) => `/#${c}/${id}`,
    ICON_CHAIN: "<svg></svg>",
    localStorage: { getItem: () => null, setItem() {} },
  });
  return { api, body: () => el("iocChainBody").innerHTML };
}

function chainWith(extraction: Record<string, unknown>[]) {
  return {
    i1: {
      iocId: "i1",
      value: "203.0.113.99",
      type: "ip",
      extraction,
      extractionTruncated: 0,
      extractionAuthoritative: true,
      enrichment: [],
      findings: [],
    },
  };
}

describe("IOC chain panel — merge and truncation disclosure (#640)", () => {
  it("says how many records a merged extraction event stands for", async () => {
    const { api, body } = panel(
      chainWith([
        {
          eventId: "e1",
          timestamp: "2026-01-01T00:00:00Z",
          endTimestamp: "2026-01-01T06:00:00Z",
          description: "Sigma: Net Conn - TgtIP: 203.0.113.10",
          severity: "Medium",
          count: 47,
        },
      ]),
    );
    api.loadIocProvenanceChains("CASE-1");
    api.openIocChainPanel("CASE-1", "i1"); // #3503: the click fetches this one chain
    await drain();
    expect(body()).toContain("47");
    expect(body()).toMatch(/1 of 47/i);
    expect(body()).toContain("2026-01-01T06:00:00Z");
  });

  it("warns when the IOC value is absent from the event text it shows", async () => {
    const { api, body } = panel(
      chainWith([
        {
          eventId: "e1",
          timestamp: "2026-01-01T00:00:00Z",
          description: "Sigma: Net Conn - TgtIP: 203.0.113.10",
          severity: "Medium",
          count: 47,
          valueHidden: true,
        },
      ]),
    );
    api.loadIocProvenanceChains("CASE-1");
    api.openIocChainPanel("CASE-1", "i1"); // #3503: the click fetches this one chain
    await drain();
    expect(body()).toMatch(/not (in|shown)/i);
  });

  it("does NOT claim a plain single-record link is merged or hidden", async () => {
    const { api, body } = panel(
      chainWith([
        {
          eventId: "e1",
          timestamp: "2026-01-01T00:00:00Z",
          description: "Sigma: Net Conn - TgtIP: 203.0.113.99",
          severity: "Medium",
        },
      ]),
    );
    api.loadIocProvenanceChains("CASE-1");
    api.openIocChainPanel("CASE-1", "i1"); // #3503: the click fetches this one chain
    await drain();
    expect(body()).not.toMatch(/1 of /i);
    expect(body()).not.toMatch(/not (in|shown)/i);
  });

  it("escapes a merged count and end time rather than interpolating markup", async () => {
    const { api, body } = panel(
      chainWith([
        {
          eventId: "e1",
          timestamp: "2026-01-01T00:00:00Z",
          endTimestamp: "<img src=x onerror=alert(1)>",
          description: "d",
          severity: "Medium",
          count: 2,
        },
      ]),
    );
    api.loadIocProvenanceChains("CASE-1");
    api.openIocChainPanel("CASE-1", "i1"); // #3503: the click fetches this one chain
    await drain();
    expect(body()).not.toContain("<img src=x");
    expect(body()).toContain("&lt;img");
  });
});

// #3503: the panel fetches the one chain the analyst opens, not every chain on case open.
describe("IOC chain panel — one chain, fetched on open (#3503)", () => {
  function harness(answer: (url: string) => { ok: boolean; status: number; body: unknown } | null) {
    const urls: string[] = [];
    const els = new Map<string, FakeEl & { open?: boolean }>();
    const el = (id: string) => {
      let e = els.get(id);
      if (!e) {
        const made: FakeEl & { open?: boolean } = {
          innerHTML: "",
          textContent: "",
          dataset: {},
          classList: {
            add: () => void (made.open = true),
            remove: () => void (made.open = false),
            contains: () => !!made.open,
          } as FakeEl["classList"],
          value: "CASE-1",
        };
        e = made;
        els.set(id, e);
      }
      return e;
    };
    const api = loadDashboardModule<ChainPanelApi & { iocChainFor(id: string): unknown }>(
      "dashboard-ioc-provenance.js",
      ["dashboard-escape.js"],
      {
        activeCaseId: "CASE-1",
        fetch: async (url: string) => {
          urls.push(url);
          const a = answer(url);
          if (!a) throw new Error("network");
          return { ok: a.ok, status: a.status, json: async () => a.body };
        },
        document: { getElementById: el, querySelectorAll: () => [] },
        DfirState: { lastState: () => null, lastFt: () => [] },
        DfirScope: { project: (s: unknown) => s },
        eventDeepLink: (c: string, id: string) => `/#${c}/${id}`,
        ICON_CHAIN: "<svg></svg>",
        localStorage: { getItem: () => null, setItem() {} },
      },
    );
    return { api, urls, body: () => el("iocChainBody").innerHTML };
  }
  const chain = chainWith([{ eventId: "e1", timestamp: "t", description: "seen", severity: "High" }]).i1;

  it("a case connect sends no chain request; opening one IOC asks for that IOC only", async () => {
    const h = harness(() => ({ ok: true, status: 200, body: chain }));
    h.api.loadIocProvenanceChains("CASE-1");
    await drain();
    expect(h.urls).toEqual([]);
    h.api.openIocChainPanel("CASE-1", "i 1");
    expect(h.body()).toMatch(/loading/i);
    await drain();
    expect(h.urls).toEqual(["/cases/CASE-1/ioc-provenance-chain?iocId=i%201"]);
    expect(h.body()).toContain("seen");
  });

  it("a second open of the same IOC reuses the fetched chain; a reload drops it and refetches the open one", async () => {
    const h = harness(() => ({ ok: true, status: 200, body: chain }));
    h.api.loadIocProvenanceChains("CASE-1");
    h.api.openIocChainPanel("CASE-1", "i1");
    await drain();
    h.api.openIocChainPanel("CASE-1", "i1");
    expect(h.urls).toHaveLength(1);
    h.api.loadIocProvenanceChains("CASE-1"); // a state push while the panel is open
    await drain();
    expect(h.urls).toHaveLength(2);
    expect(h.body()).toContain("seen");
  });

  it("a failed read says so in the panel instead of 'no provenance data'", async () => {
    const h = harness(() => ({ ok: false, status: 500, body: { error: "boom" } }));
    h.api.loadIocProvenanceChains("CASE-1");
    h.api.openIocChainPanel("CASE-1", "i1");
    await drain();
    expect(h.body()).toMatch(/could not load/i);
    expect(h.body()).toContain("500");
    expect(h.api.iocChainFor("i1")).toBeUndefined();
  });

  it("an unknown IOC (404) reads as no provenance data; a network failure as could not load", async () => {
    const h404 = harness(() => ({ ok: false, status: 404, body: { error: "nope" } }));
    h404.api.loadIocProvenanceChains("CASE-1");
    h404.api.openIocChainPanel("CASE-1", "i1");
    await drain();
    expect(h404.body()).toMatch(/no provenance data/i);
    const hNet = harness(() => null);
    hNet.api.loadIocProvenanceChains("CASE-1");
    hNet.api.openIocChainPanel("CASE-1", "i1");
    await drain();
    expect(hNet.body()).toMatch(/could not load/i);
  });

  it("only the newest open lands: a slow answer for an IOC the analyst moved away from is dropped", async () => {
    const h = harness((url) => {
      const id = url.split("iocId=")[1];
      return { ok: true, status: 200, body: { ...chain, value: id } };
    });
    h.api.loadIocProvenanceChains("CASE-1");
    h.api.openIocChainPanel("CASE-1", "first");
    h.api.openIocChainPanel("CASE-1", "second");
    await drain();
    expect(h.api.iocChainFor("first")).toBeUndefined();
    expect((h.api.iocChainFor("second") as { value: string }).value).toBe("second");
  });

  it("a repeated click while the chain is loading sends one request", async () => {
    const h = harness(() => ({ ok: true, status: 200, body: chain }));
    h.api.loadIocProvenanceChains("CASE-1");
    h.api.openIocChainPanel("CASE-1", "i1");
    h.api.openIocChainPanel("CASE-1", "i1");
    await drain();
    expect(h.urls).toHaveLength(1);
  });

  it("during a reload the chain on screen stays exportable until its refetch answers", async () => {
    let fail = false;
    const h = harness(() =>
      fail ? { ok: false, status: 500, body: {} } : { ok: true, status: 200, body: chain },
    );
    h.api.loadIocProvenanceChains("CASE-1");
    h.api.openIocChainPanel("CASE-1", "i1");
    await drain();
    fail = true;
    h.api.loadIocProvenanceChains("CASE-1");
    expect(h.api.iocChainFor("i1")).toBeTruthy(); // still what the panel shows
    await drain();
    expect(h.api.iocChainFor("i1")).toBeUndefined(); // the refetch failed: nothing stale to export
    expect(h.body()).toMatch(/could not load/i);
  });
});
