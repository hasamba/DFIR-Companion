import { describe, expect, it, vi } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3032 — finding false-positive markers are matched by TITLE (applyFalsePositive), but a ticked
// "similar item" was sent with its id as the ref. For a finding that wrote a marker nothing ever
// applied. A ticked finding candidate now goes out with its title; an event keeps its id.

interface FpModalApi {
  initFalsePositiveModal(): void;
  openFalsePositiveModal(
    kind: string,
    ref: string,
    label: string,
    extraRefs?: { kind: string; ref: string; label: string; findingId?: string }[],
    onDone?: (() => void) | null,
    findingId?: string,
  ): void;
}

type Handler = (e?: unknown) => unknown;
type Item = { kind: string; ref: string; label: string; findingId?: string };

function fakeElement() {
  const handlers: Record<string, Handler> = {};
  return {
    handlers,
    value: "",
    checked: false,
    disabled: false,
    textContent: "",
    innerHTML: "",
    style: {} as Record<string, string>,
    classList: { add: () => {}, remove: () => {}, contains: () => false },
    addEventListener: (type: string, fn: Handler) => {
      handlers[type] = fn;
    },
  };
}

function checkbox(kind: string, value: string, label: string) {
  return { value, dataset: { kind, label } };
}

function harness(ticked: ReturnType<typeof checkbox>[]) {
  const els: Record<string, ReturnType<typeof fakeElement>> = {};
  const el = (id: string) => (els[id] ??= fakeElement());
  el("caseId").value = "c1";
  const previewed: Item[] = [];
  const fetch = vi.fn(async (_url: string, _init?: { body: string }) => ({
    ok: true,
    status: 200,
    json: async () => ({ candidates: [] }),
  }));
  const api = loadDashboardModule<FpModalApi>("dashboard-false-positive.js", ["dashboard-escape.js"], {
    document: {
      getElementById: el,
      querySelectorAll: (sel: string) => (sel === ".fp-candidate:checked" ? ticked : []),
    },
    fetch,
    investigatorName: () => "Alice",
    commitFalsePositives: () => {},
    // #3233: the cascade preview (dashboard-fp-preview.js) answers Apply.
    fpPreviewConfirm: async (_caseId: string, body: { items: Item[] }) => {
      previewed.push(...body.items);
      return true;
    },
    fpPreviewCancel: () => {},
  });
  api.initFalsePositiveModal();
  const confirmItems = async () => {
    fetch.mockClear();
    await el("fpConfirmBtn").handlers.click();
    const [url, init] = fetch.mock.calls[0];
    expect(url).toBe("/cases/c1/false-positive/batch");
    return JSON.parse(init!.body).items as Item[];
  };
  const confirmOne = async () => {
    fetch.mockClear();
    await el("fpConfirmBtn").handlers.click();
    const [url, init] = fetch.mock.calls[0];
    expect(url).toBe("/cases/c1/false-positive");
    return JSON.parse(init!.body) as Item;
  };
  /** The body of the last "find similar items" request, the list's own or the Ask-AI pass. */
  const lastSuggest = () => {
    const [url, init] = fetch.mock.calls.at(-1)!;
    expect(url).toBe("/cases/c1/false-positive/suggest");
    return JSON.parse(init!.body) as { kind: string; ref: string; ai?: boolean };
  };
  return { api, el, previewed, confirmItems, confirmOne, lastSuggest };
}

describe("ticked similar items are marked by the key their kind is matched on (#3032)", () => {
  it("a ticked finding candidate is sent with its title as the ref", async () => {
    const h = harness([checkbox("finding", "f2", "Lateral movement (second host)")]);
    h.api.openFalsePositiveModal("finding", "Lateral movement", "Lateral movement");
    const items = await h.confirmItems();
    expect(items[1]).toEqual({
      kind: "finding",
      ref: "Lateral movement (second host)",
      label: "Lateral movement (second host)",
      findingId: "f2",
    });
  });

  it("a ticked event candidate is still sent with its id", async () => {
    const h = harness([checkbox("event", "e2", "PsExec run again")]);
    h.api.openFalsePositiveModal("event", "e1", "PsExec run");
    const items = await h.confirmItems();
    expect(items[1]).toEqual({ kind: "event", ref: "e2", label: "PsExec run again" });
  });
});

// #4192 — two rule findings can have one title, so the mark carries the finding's id as well.
describe("a mark says which finding it was put on (#4192)", () => {
  const TITLE = "Script commands on SRV-DEMO";

  it("sends the id of the card's finding, to the preview and to the save", async () => {
    const h = harness([]);
    h.api.openFalsePositiveModal("finding", TITLE, TITLE, [], null, "f-cmd-e6");
    expect(await h.confirmOne()).toMatchObject({ kind: "finding", ref: TITLE, findingId: "f-cmd-e6" });
    expect(h.previewed).toEqual([{ kind: "finding", ref: TITLE, label: TITLE, findingId: "f-cmd-e6" }]);
  });

  it("looks for similar items by the finding's id, not by a title two findings share", async () => {
    const h = harness([]);
    h.api.openFalsePositiveModal("finding", TITLE, TITLE, [], null, "f-cmd-e6");
    expect(h.lastSuggest()).toEqual({ kind: "finding", ref: "f-cmd-e6" });
    await h.el("fpAskAiBtn").handlers.click();
    expect(h.lastSuggest()).toEqual({ kind: "finding", ref: "f-cmd-e6", ai: true });
  });

  it("sends an event as before", () => {
    const h = harness([]);
    h.api.openFalsePositiveModal("event", "e1", "PsExec run");
    expect(h.lastSuggest()).toEqual({ kind: "event", ref: "e1" });
  });

  it("a bulk mark sends the id of every selected finding", () => {
    const opened: unknown[][] = [];
    const api = loadDashboardModule<{ bulkMarkFindingsFalsePositive(): void }>(
      "dashboard-bulk-findings.js",
      ["dashboard-escape.js"],
      {
        document: { getElementById: () => ({ value: "c1" }), querySelectorAll: () => [] },
        DfirSelection: { findings: { count: () => 2, ids: () => ["f-cmd-e5", "f-cmd-e6"], clear: () => {} } },
        DfirState: {
          lastState: () => ({ findings: ["f-cmd-e5", "f-cmd-e6"].map((id) => ({ id, title: TITLE })) }),
        },
        openFalsePositiveModal: (...args: unknown[]) => opened.push(args),
      },
    );
    api.bulkMarkFindingsFalsePositive();
    const [kind, ref, , extraRefs, , findingId] = opened[0];
    expect([kind, ref, findingId]).toEqual(["finding", TITLE, "f-cmd-e5"]);
    expect(extraRefs).toEqual([{ kind: "finding", ref: TITLE, label: TITLE, findingId: "f-cmd-e6" }]);
  });
});

// #4212 — two similar findings can have one title, so each says which act it is about.
describe("a similar finding says its id, time, host and account (#4212)", () => {
  const TITLE = "Script commands on SRV-DEMO";
  const SID = "S-1-5-21-1000000001-1000000002-1000000003-1104";
  const candidate = (id: string, kind = "finding") => ({
    id,
    kind,
    label: TITLE,
    score: 1,
    reasons: ["same title"],
  });
  const event = (id: string, time: string, over: Record<string, unknown> = {}) => ({
    id,
    timestamp: `2026-01-${time}`,
    asset: "SRV-DEMO",
    relatedFindingIds: [],
    ...over,
  });
  const ranBy = (name: string) => ({ canonical: { actor: { kind: "account", name } } });

  function listHtml(state: unknown, candidates = [candidate("f-cmd-e5"), candidate("f-cmd-e6")]): string {
    const list = fakeElement();
    const api = loadDashboardModule<{ renderFpCandidates(data: unknown): void }>(
      "dashboard-false-positive.js",
      ["dashboard-escape.js"],
      {
        document: { getElementById: () => list },
        ...(state ? { DfirState: { lastState: () => state } } : {}),
      },
    );
    api.renderFpCandidates({ candidates });
    return list.innerHTML;
  }
  /** The facts line of each candidate, in order, as text. */
  const facts = (html: string): string[] =>
    [...html.matchAll(/class="fp-candidate-facts"[^>]*>([^<]*)</g)].map((m) => m[1]);
  const finding = (id: string, firstSeen: string, relatedEventIds?: string[]) => ({
    id,
    title: TITLE,
    firstSeen,
    relatedEventIds,
  });

  it("tells two findings of one title apart, and keeps the saved title as it is", () => {
    const html = listHtml({
      findings: [
        finding("f-cmd-e5", "2026-01-10T08:00:00Z", ["e5", "e7"]),
        finding("f-cmd-e6", "2026-01-12T22:00:00Z"),
      ],
      forensicTimeline: [
        event("e5", "10T08:00:00Z", ranBy("CORP\\demo-a")),
        event("e7", "10T08:20:00Z", ranBy("corp\\demo-a")),
        event("e6", "12T22:00:00Z", { relatedFindingIds: ["f-cmd-e6"], canonical: { account: { id: SID } } }),
        event("e8", "13T22:00:00Z", { asset: "SRV-OTHER", ...ranBy("CORP\\other") }),
      ],
    });
    expect(facts(html)).toEqual([
      "f-cmd-e5 · 2026-01-10 08:00 to 2026-01-10 08:20 UTC · host SRV-DEMO · account CORP\\demo-a",
      `f-cmd-e6 · 2026-01-12 22:00 UTC · host SRV-DEMO · account ${SID}`,
    ]);
    expect([...html.matchAll(/data-label="([^"]*)"/g)].map((m) => m[1])).toEqual([TITLE, TITLE]);
  });

  it("says when the rows name no host or account", () => {
    const html = listHtml({
      findings: [finding("f-cmd-e5", "2026-01-10T08:00:00Z", ["e5"])],
      forensicTimeline: [event("e5", "10T08:00:00Z", { asset: undefined })],
    });
    expect(facts(html)[0]).toBe("f-cmd-e5 · 2026-01-10 08:00 UTC · host not recorded · account not recorded");
  });

  it("gives the id and the day only when no row is loaded, and says when only some are", () => {
    const findings = [
      finding("f-cmd-e5", "2026-01-10T08:00:00Z", ["e5"]),
      finding("f-cmd-e6", "2026-01-12T22:00:00Z", ["e6", "e7", "e9"]),
    ];
    const html = listHtml({
      findings,
      forensicTimeline: [event("e6", "12T22:00:00Z", ranBy("CORP\\demo-b"))],
    });
    expect(facts(html)).toEqual([
      "f-cmd-e5 · 2026-01-10",
      "f-cmd-e6 · 2026-01-12 22:00 UTC · host SRV-DEMO · account CORP\\demo-b · 1 of 3 events loaded",
    ]);
    expect(facts(listHtml(undefined))).toEqual(["f-cmd-e5", "f-cmd-e6"]);
  });

  it("does not read an address as an account, counts a long list, and escapes a hostile name", () => {
    const hosts = ["<img src=x onerror=alert(1)>", "SRV-2", "SRV-3", "SRV-4", "SRV-5"];
    const html = listHtml(
      {
        findings: [finding("f-cmd-e5", "2026-01-10T08:00:00Z")],
        forensicTimeline: hosts.map((asset, i) =>
          event(`e${i}`, "10T08:00:00Z", {
            asset,
            relatedFindingIds: ["f-cmd-e5"],
            canonical: { actor: { kind: "network", name: "192.0.2.9" } },
          }),
        ),
      },
      [candidate("f-cmd-e5")],
    );
    expect(html).not.toContain("<img");
    expect(facts(html)[0]).toContain("host &lt;img src=x onerror=alert(1)&gt;, SRV-2, SRV-3, 2 more");
    expect(facts(html)[0]).toContain("account not recorded");
  });

  it("leaves an event candidate as it was", () => {
    expect(facts(listHtml({ findings: [], forensicTimeline: [] }, [candidate("e5", "event")]))).toEqual([]);
  });
});
