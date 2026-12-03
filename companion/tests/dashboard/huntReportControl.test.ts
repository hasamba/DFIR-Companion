import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { vqlFingerprint } from "../../src/analysis/huntOutcomes.js";

// #3222 — the "Ran it" control on every hunt card (public/js/dashboard-hunt-report.js).

interface Api {
  huntQueryFingerprint: (q: string) => string;
  huntReportHtml: () => string;
  wireHuntReport: (root: unknown, sel: string, metaOf: (card: unknown) => Record<string, unknown>) => void;
  setHuntReportLedger: (caseId: string, hunts: unknown[]) => void;
  huntPivotLanguage: (key: string, tool?: string) => string;
}

// The smallest DOM the control touches: one card holding the control's three buttons and a message.
function fakeCard() {
  const msg = { textContent: "", classList: { toggle: () => undefined } };
  const buttons = ["found", "nothing", "not-run"].map((outcome) => {
    const attrs: Record<string, string> = {};
    return {
      dataset: { outcome },
      disabled: false,
      attrs,
      setAttribute: (k: string, v: string) => (attrs[k] = v),
      closest: function () {
        return this;
      },
    };
  });
  let onClick: ((e: unknown) => void) | undefined;
  const ctl: Record<string, unknown> = {
    dataset: {},
    isConnected: true,
    addEventListener: (_: string, fn: (e: unknown) => void) => (onClick = fn),
    querySelectorAll: (sel: string) => (sel === ".hunt-report-btn" ? buttons : []),
    querySelector: (sel: string) => (sel === ".hunt-report-msg" ? msg : null),
  };
  const card = {
    querySelector: (sel: string) => (sel === ".hunt-report" ? ctl : null),
    querySelectorAll: () => [],
  };
  const root = { querySelectorAll: () => [card] };
  const click = (outcome: string) =>
    onClick?.({
      stopPropagation: () => undefined,
      target: buttons.find((b) => b.dataset.outcome === outcome),
    });
  return { root, card, ctl, msg, buttons, click };
}

function load(fetchImpl: (url: string, init: { body: string }) => Promise<unknown>) {
  const document = {
    getElementById: (id: string) => (id === "caseId" ? { value: "c1" } : null),
    querySelectorAll: () => [],
  };
  return loadDashboardModule<Api>("dashboard-hunt-report.js", ["dashboard-escape.js"], {
    document,
    fetch: fetchImpl,
  });
}

const flush = () => new Promise((r) => setTimeout(r, 0));

describe("the Ran it control (#3222)", () => {
  it("fingerprints a query exactly like the server", () => {
    const api = load(async () => ({}));
    for (const q of [
      "SELECT * FROM pslist()",
      "  DeviceProcessEvents\n| where  x == 1 ",
      "#event_simpleName=DnsRequest",
    ])
      expect(api.huntQueryFingerprint(q)).toBe(vqlFingerprint(q));
    expect(api.huntQueryFingerprint("   ")).toBe("");
  });

  it("renders the three outcomes", () => {
    const html = load(async () => ({})).huntReportHtml();
    expect(html).toContain("Ran it:");
    expect(html).toContain('data-outcome="found"');
    expect(html).toContain('data-outcome="nothing"');
    expect(html).toContain('data-outcome="not-run"');
    expect(html).toContain("Could not run");
  });

  it("posts the card's current query with its language, kind and techniques", async () => {
    const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const api = load(async (url, init) => {
      calls.push({ url, body: JSON.parse(init.body) });
      return { ok: true, json: async () => ({ recorded: {} }) };
    });
    const f = fakeCard();
    api.wireHuntReport(f.root, ".msh-card", () => ({
      query: "DeviceProcessEvents | take 5",
      title: "Example",
      source: "playbook",
      language: "kql-device",
      mitreTechniques: ["T1059"],
    }));
    f.click("nothing");
    await flush();
    await flush();
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe("/cases/c1/hunt-outcomes/report");
    expect(calls[0].body).toEqual({
      query: "DeviceProcessEvents | take 5",
      outcome: "nothing",
      title: "Example",
      source: "playbook",
      language: "kql-device",
      mitreTechniques: ["T1059"],
    });
    expect(f.msg.textContent).toMatch(/Recorded: found nothing/);
    expect(f.buttons[1].attrs["aria-pressed"]).toBe("true");
  });

  it("sends coverage only when the live-snapshot box is ticked", async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const api = load(async (_u, init) => {
      bodies.push(JSON.parse(init.body));
      return { ok: true, json: async () => ({}) };
    });
    const f = fakeCard();
    api.wireHuntReport(f.root, ".vhs-vql-card", () => ({
      query: "SELECT * FROM pslist()",
      coverage: "snapshot",
    }));
    f.click("nothing");
    await flush();
    expect(bodies[0]).toMatchObject({ coverage: "snapshot", language: "vql", source: "fleet" });
  });

  it("shows the server's refusal and leaves nothing marked", async () => {
    const api = load(async () => ({
      ok: false,
      json: async () => ({ error: "use Collect in the Hunting Profile" }),
    }));
    const f = fakeCard();
    api.wireHuntReport(f.root, ".x", () => ({ query: "SELECT * FROM pslist()" }));
    f.click("found");
    await flush();
    await flush();
    expect(f.msg.textContent).toMatch(/Collect/);
    expect(f.buttons.every((b) => b.attrs["aria-pressed"] !== "true")).toBe(true);
  });

  it("marks a query already recorded in the case's ledger, and only for that case", () => {
    const api = load(async () => ({}));
    const q = "#event_simpleName=DnsRequest";
    api.setHuntReportLedger("c1", [
      { via: "report", language: "cql", vqlFingerprint: vqlFingerprint(q), status: "not-run" },
      { language: "vql", vqlFingerprint: "abc", status: "collected", foundEvidence: true }, // an in-app deploy
    ]);
    const f = fakeCard();
    api.wireHuntReport(f.root, ".x", () => ({ query: q, language: "cql" }));
    expect(f.msg.textContent).toBe("Recorded: could not run");
    expect(f.buttons[2].attrs["aria-pressed"]).toBe("true");

    api.setHuntReportLedger("other-case", []);
    const g = fakeCard();
    api.wireHuntReport(g.root, ".x", () => ({ query: q, language: "cql" }));
    expect(g.msg.textContent).toBe("");
  });

  it("a 🔍 pivot VQL that reads live state is sent as a snapshot", async () => {
    const bodies: Array<Record<string, unknown>> = [];
    const document = {
      getElementById: (id: string) => (id === "caseId" ? { value: "c1" } : null),
      querySelectorAll: () => [],
    };
    const api = loadDashboardModule<Api & { wirePivotHuntReport: (...a: unknown[]) => void }>(
      "dashboard-hunt-report.js",
      ["dashboard-escape.js", "dashboard-hunt-snapshot.js"],
      {
        document,
        fetch: async (_u: string, init: { body: string }) => {
          bodies.push(JSON.parse(init.body));
          return { ok: true, json: async () => ({}) };
        },
      },
    );
    const f = fakeCard();
    (f.card as Record<string, unknown>).dataset = { idx: "0", lang: "vql" };
    api.wirePivotHuntReport(f.root, () => "SELECT * FROM pslist() WHERE Name =~ 'x'", "", ["T1059"]);
    f.click("nothing");
    await flush();
    expect(bodies[0]).toMatchObject({ coverage: "snapshot", title: "Indicator pivot hunt", language: "vql" });
  });

  it("offers the control on the 🔍 modal's query cards only, never on rule cards", () => {
    const api = load(async () => ({}));
    expect(api.huntPivotLanguage("defender")).toBe("kql-device");
    expect(api.huntPivotLanguage("crowdstrike")).toBe("cql");
    expect(api.huntPivotLanguage("velociraptor", "Velociraptor — hunt (all clients)")).toBe("vql");
    // The one-client notebook card gets none: one pivot must not count as two misses.
    expect(api.huntPivotLanguage("velociraptor", "Velociraptor — notebook (one client)")).toBe("");
    expect(api.huntPivotLanguage("sigma")).toBe("");
    expect(api.huntPivotLanguage("yara")).toBe("");
  });
});
