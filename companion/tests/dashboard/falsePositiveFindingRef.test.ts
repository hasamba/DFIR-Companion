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
