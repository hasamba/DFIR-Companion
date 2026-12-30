import { afterEach, describe, expect, it, vi } from "vitest";

/**
 * A CASE SWITCH CLEARS THE HUNT RESULT ON SCREEN (#3264).
 *
 * The result of a hunt run in case A used to survive a switch to case B. Add to notebook then
 * wrote case A's text and event links into case B's notebook, Attach to finding sent case A's
 * event ids to case B, Next sent case A's cursor to case B, and Export CSV named case A's rows
 * after case B. A run still in flight at the switch also landed in case B's workbench.
 *
 * The workbench wires itself to the DOM on import, so this gives it a small fake DOM (the same
 * shape as huntWorkbenchSavedSelection.test.ts).
 */

type Listener = (event?: unknown) => unknown;

class FakeElement {
  id: string;
  value = "";
  textContent = "";
  className = "";
  disabled = false;
  title = "";
  selectionStart = 0;
  placeholder = "";
  nonce = "";
  href = "";
  download = "";
  clicks = 0;
  innerHTML = "";
  dataset: Record<string, string> = {};
  classList = { remove: () => {}, add: () => {} };
  listeners = new Map<string, Listener[]>();
  constructor(id: string) {
    this.id = id;
  }
  addEventListener(type: string, listener: Listener): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  async fire(type: string): Promise<void> {
    for (const listener of this.listeners.get(type) ?? []) await listener({ target: this });
  }
  click(): void {
    this.clicks += 1;
  }
  appendChild(): void {}
  focus(): void {}
  scrollIntoView(): void {}
  querySelectorAll(): unknown[] {
    return [];
  }
}

interface Call {
  method: string;
  url: string;
  body: Record<string, unknown> | null;
}

interface Harness {
  el: (id: string) => FakeElement;
  calls: Call[];
  links: FakeElement[];
  /** Run the MutationObserver callback, as a dashboard re-render would. */
  rerender: () => Promise<void>;
  /** Hold the next POST /execute reply until release() is called. */
  holdExecute: () => { release: () => void };
  settle: () => Promise<void>;
  /** Answer every later POST /execute with this status and body. */
  answerExecute: (status: number, value: unknown) => void;
}

const RESULT = {
  matched: 2,
  scanned: 50,
  durationMs: 3,
  explanation: "ran",
  dataset: "forensic",
  nextCursor: "cursor-a",
  events: [
    { id: "ev-a1", timestamp: "2026-01-01T10:00:00Z", severity: "High", host: "WS-A", description: "x" },
    { id: "ev-a2", timestamp: "2026-01-01T10:01:00Z", severity: "High", host: "WS-A", description: "y" },
  ],
};

/** Hold a reply until the gate opens, but reject at once on abort, the way a real fetch does. */
function abortable(gate: Promise<void>, signal?: AbortSignal): Promise<void> {
  if (!signal) return gate;
  return new Promise<void>((resolve, reject) => {
    const abort = () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
    if (signal.aborted) return abort();
    signal.addEventListener("abort", abort, { once: true });
    void gate.then(resolve);
  });
}

async function mount(): Promise<Harness> {
  const elements = new Map<string, FakeElement>();
  const el = (id: string): FakeElement => {
    if (!elements.has(id)) elements.set(id, new FakeElement(id));
    return elements.get(id)!;
  };
  el("caseId").value = "case-a";
  el("hqDataset").value = "forensic";
  el("hqQuery").value = "severity>=High";
  const calls: Call[] = [];
  const links: FakeElement[] = [];
  let executeGate: Promise<void> | null = null;
  let answer: { status: number; value: unknown } = { status: 200, value: RESULT };
  let observerCallback: () => void = () => {};

  vi.stubGlobal("document", {
    readyState: "complete",
    getElementById: (id: string) => (id === "dfir-runtime-styles" ? null : el(id)),
    createElement: (tag: string) => {
      const created = new FakeElement(tag);
      if (tag === "a") links.push(created);
      return created;
    },
    head: new FakeElement("head"),
    body: new FakeElement("body"),
    querySelectorAll: () => [],
  });
  vi.stubGlobal(
    "MutationObserver",
    class {
      constructor(callback: () => void) {
        observerCallback = callback;
      }
      observe(): void {}
    },
  );
  vi.stubGlobal("requestAnimationFrame", (fn: () => void) => {
    fn();
    return 0;
  });
  vi.stubGlobal("localStorage", { getItem: () => null, setItem: () => {} });
  vi.stubGlobal("prompt", () => "finding-1");
  type Init = { method?: string; body?: string; signal?: AbortSignal };
  vi.stubGlobal("fetch", async (url: string, init: Init = {}) => {
    const method = init.method ?? "GET";
    const body = init.body ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    calls.push({ method, url, body });
    const reply = (value: unknown) => ({ ok: true, status: 200, json: async () => value });
    if (url.endsWith("/execute")) {
      const gate = executeGate;
      executeGate = null;
      if (gate) await abortable(gate, init.signal);
      const { status, value } = answer;
      return { ok: status < 400, status, json: async () => value };
    }
    if (url.endsWith("/saved")) return reply([]);
    if (url.endsWith("/notebook")) return reply({ ok: true });
    if (url.endsWith("/finding-evidence")) return reply({ addedEventIds: body?.eventIds ?? [] });
    return reply({ fields: [], grammar: "" });
  });

  vi.resetModules();
  await import("../../../public/js/hunt-workbench.js");
  const settle = async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
    await new Promise((resolve) => setImmediate(resolve));
  };
  await settle();
  return {
    el,
    calls,
    links,
    settle,
    answerExecute: (status, value) => void (answer = { status, value }),
    rerender: async () => {
      observerCallback();
      await settle();
    },
    holdExecute: () => {
      let release = () => {};
      executeGate = new Promise<void>((resolve) => {
        release = resolve;
      });
      return { release };
    },
  };
}

async function click(h: Harness, id: string): Promise<void> {
  await h.el(id).fire("click");
  await h.settle();
}

async function switchByChange(h: Harness, to: string): Promise<void> {
  h.el("caseId").value = to;
  await h.el("caseId").fire("change");
  await h.settle();
}

function postsTo(h: Harness, fragment: string): Call[] {
  return h.calls.filter((c) => c.method === "POST" && c.url.includes(fragment));
}

function expectCleared(h: Harness): void {
  expect(h.el("hqNotebook").disabled).toBe(true);
  expect(h.el("hqFindingEvidence").disabled).toBe(true);
  expect(h.el("hqNext").disabled).toBe(true);
  expect(h.el("hqResults").innerHTML).toContain("Run a query to see results.");
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("hunt workbench — a case switch clears the result (#3264)", () => {
  it("the result is there before the switch (control)", async () => {
    const h = await mount();
    await click(h, "hqRun");
    expect(h.el("hqNotebook").disabled).toBe(false);
    expect(h.el("hqNext").disabled).toBe(false);
    expect(h.el("hqResults").innerHTML).toContain("ev-a1");
  });

  it("a picker change clears the result and nothing is written into the new case", async () => {
    const h = await mount();
    await click(h, "hqRun");
    await switchByChange(h, "case-b");

    expectCleared(h);
    await click(h, "hqNotebook");
    await click(h, "hqFindingEvidence");
    await click(h, "hqNext");
    expect(postsTo(h, "/cases/case-b/notebook")).toHaveLength(0);
    expect(postsTo(h, "case-b").filter((c) => c.url.endsWith("/finding-evidence"))).toHaveLength(0);
    expect(postsTo(h, "case-b").filter((c) => c.url.endsWith("/execute"))).toHaveLength(0);
  });

  it("a silent switch (seen on re-render) clears the result too", async () => {
    const h = await mount();
    await click(h, "hqRun");
    h.el("caseId").value = "case-b";
    await h.rerender();

    expectCleared(h);
    await click(h, "hqNotebook");
    expect(postsTo(h, "/notebook")).toHaveLength(0);
  });

  it("a reply that lands after the switch is dropped", async () => {
    const h = await mount();
    const gate = h.holdExecute();
    void h.el("hqRun").fire("click");
    await h.settle();
    await switchByChange(h, "case-b");
    gate.release();
    await h.settle();

    expectCleared(h);
    await click(h, "hqNotebook");
    expect(postsTo(h, "/notebook")).toHaveLength(0);
  });

  it("Export CSV after a switch exports nothing", async () => {
    const h = await mount();
    await click(h, "hqRun");
    await switchByChange(h, "case-b");
    await click(h, "hqExport");
    expect(h.links.filter((link) => link.clicks > 0)).toHaveLength(0);
  });

  it("a change event for the same case keeps the result", async () => {
    const h = await mount();
    await click(h, "hqRun");
    await switchByChange(h, "case-a");
    expect(h.el("hqNotebook").disabled).toBe(false);
    await click(h, "hqNotebook");
    expect(postsTo(h, "/cases/case-a/notebook")).toHaveLength(1);
  });
});

describe("hunt workbench — a replaced run keeps the newer run cancellable (#3271)", () => {
  it("Cancel after a second Run cancels the second run", async () => {
    const h = await mount();
    h.holdExecute();
    void h.el("hqRun").fire("click");
    await h.settle();
    const second = h.holdExecute();
    void h.el("hqRun").fire("click");
    await h.settle();

    const executes = postsTo(h, "/execute");
    expect(executes).toHaveLength(2);
    const secondId = executes[1].body?.executionId as string;
    expect(secondId).toBeTruthy();
    expect(h.el("hqCancel").disabled).toBe(false);
    expect(h.el("hqRun").disabled).toBe(true);

    await click(h, "hqCancel");
    expect(postsTo(h, `/executions/${secondId}/cancel`)).toHaveLength(1);
    second.release();
    await h.settle();
  });
});

describe("hunt workbench — a stopped ordered hunt leaves no result on screen (#4387)", () => {
  const CHAIN = "sequence by host.name within 1h (id=a) then (id=b)";
  const INCOMPLETE = 'Hunt incomplete: Query exceeded the execution time limit. This is not "no match".';

  async function afterAResult(): Promise<Harness> {
    const h = await mount();
    await click(h, "hqRun");
    h.el("hqQuery").value = CHAIN;
    return h;
  }

  function expectStopped(h: Harness): void {
    expect(h.el("hqResults").innerHTML).toContain("Hunt incomplete");
    expect(h.el("hqResults").innerHTML).not.toContain("ev-a1");
    expect(h.el("hqStatus").textContent).toContain("Hunt incomplete");
    expect(h.el("hqNotebook").disabled).toBe(true);
    expect(h.el("hqNext").disabled).toBe(true);
  }

  it("a time stop clears the previous result and says incomplete", async () => {
    const h = await afterAResult();
    h.answerExecute(429, { error: { code: "resource_limit", message: INCOMPLETE } });
    await click(h, "hqRun");
    expectStopped(h);
    await click(h, "hqExport");
    expect(h.links.filter((link) => link.clicks > 0)).toHaveLength(0);
  });

  it("Cancel does the same", async () => {
    const h = await afterAResult();
    h.holdExecute();
    void h.el("hqRun").fire("click");
    await h.settle();
    await click(h, "hqCancel");
    expectStopped(h);
  });

  it("a case switch during the run writes no message into the new case", async () => {
    const h = await afterAResult();
    h.holdExecute();
    void h.el("hqRun").fire("click");
    await h.settle();
    await switchByChange(h, "case-b");
    expectCleared(h);
  });

  it("a stopped plain hunt keeps its result, as before", async () => {
    const h = await mount();
    await click(h, "hqRun");
    h.answerExecute(429, { error: { code: "resource_limit", message: "Query exceeded the limit" } });
    await click(h, "hqRun");
    expect(h.el("hqResults").innerHTML).toContain("ev-a1");
  });
});
