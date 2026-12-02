// Behavioural tests for the isolated-world half of the capture pipeline (artifactCapture.ts, #102).
//
// The receiving end of the MAIN-world hook is a window.postMessage listener, and that channel is
// page-forgeable (#430): any script on the page can post a DFIR_CAPTURE_MSG. bridge.ts's
// isAcceptableCaptureBody predicate is tested in pageHook.test.ts; what these tests pin is that the
// listener actually checks `ev.source === window` and calls that predicate, so a regression that
// drops either check goes red instead of shipping (#2171).
//
// The extension's vitest environment is plain `node` (no jsdom), so window/document/location and
// the browser namespace are hand-rolled stubs, installed fresh per test before a dynamic import.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DFIR_CAPTURE_MSG, DFIR_CONFIG_MSG, DFIR_READY_MSG, MAX_CAPTURE_BODY } from "../src/adapters/bridge.js";
import type { CaptureStatusResult } from "../src/types.js";

type Listener = (...args: unknown[]) => unknown;

interface FakeElement {
  id: string;
  type?: string;
  textContent: string;
  style: Record<string, string>;
  addEventListener: Listener;
  getBoundingClientRect: () => { left: number; top: number; width: number; height: number };
  remove: () => void;
}

const VELOCIRAPTOR_URL = "https://velociraptor.lab.test/app/index.html";
const GET_TABLE_BODY = JSON.stringify({
  columns: ["Name", "Pid"],
  rows: [{ cell: ["svchost.exe", "1234"] }, { cell: ["cmd.exe", "5678"] }],
});

let pageListener: ((ev: { source: unknown; data: unknown }) => void) | undefined;
let hashListener: (() => void) | undefined;
let fakeLocation: { href: string };
let extensionListener: Listener | undefined;
let postMessage: ReturnType<typeof vi.fn>;
let sendMessage: ReturnType<typeof vi.fn>;
let elements: Map<string, FakeElement>;

function fakeElement(): FakeElement {
  const el: FakeElement = {
    id: "",
    textContent: "",
    style: {},
    addEventListener: vi.fn(),
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 100, height: 30 }),
    remove: () => { elements.delete(el.id); },
  };
  return el;
}

function installGlobals(href: string, caseId = "c1"): void {
  elements = new Map();
  pageListener = undefined;
  hashListener = undefined;
  extensionListener = undefined;
  postMessage = vi.fn();
  sendMessage = vi.fn(() => Promise.resolve(undefined));

  const fakeWindow = {
    addEventListener: vi.fn((type: string, handler: (ev: { source: unknown; data: unknown }) => void) => {
      if (type === "message") pageListener = handler;
      if (type === "hashchange") hashListener = handler as unknown as () => void;
    }),
    postMessage,
    setTimeout: (fn: () => void, ms: number) => setTimeout(fn, ms),
    innerWidth: 1280,
    innerHeight: 800,
  };
  const body = { appendChild: (el: FakeElement) => { elements.set(el.id, el); } };
  const fakeDocument = {
    title: "",
    body,
    documentElement: body,
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: () => fakeElement(),
    querySelectorAll: () => [],
  };
  vi.stubGlobal("window", fakeWindow);
  vi.stubGlobal("document", fakeDocument);
  fakeLocation = { href };
  vi.stubGlobal("location", fakeLocation);
  vi.stubGlobal("MutationObserver", class { observe(): void { /* no-op */ } });

  const browserApi = {
    runtime: {
      sendMessage,
      onMessage: { addListener: (fn: Listener) => { extensionListener = fn; } },
    },
    storage: {
      local: {
        get: () => Promise.resolve({ settings: { caseId } }),
        set: () => Promise.resolve(),
      },
      onChanged: { addListener: vi.fn() },
    },
  };
  vi.doMock("../src/browser.js", () => ({ browserApi }));
}

async function loadModule(href = VELOCIRAPTOR_URL) {
  vi.resetModules();
  installGlobals(href);
  const mod = await import("../src/artifactCapture.js");
  await mod.initArtifactCapture();
  return mod;
}

// Let ingestCapturedBody's awaited decode settle. Several macrotask turns so a negative assertion
// ("nothing was ingested") cannot pass merely because the async work had not finished yet.
async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0));
}

function status(): CaptureStatusResult {
  let result: CaptureStatusResult | undefined;
  extensionListener?.({ kind: "get_capture_status" }, {}, (r: CaptureStatusResult) => { result = r; });
  if (!result) throw new Error("get_capture_status got no response");
  return result;
}

function dispatchPage(source: unknown, data: unknown): void {
  if (!pageListener) throw new Error("no window message listener registered");
  pageListener({ source, data });
}

function configPosts(): unknown[] {
  return postMessage.mock.calls
    .map((c) => c[0] as { source?: string; patterns?: string[] })
    .filter((m) => m.source === DFIR_CONFIG_MSG);
}

beforeEach(() => {
  vi.useRealTimers();
});

afterEach(() => {
  vi.doUnmock("../src/browser.js");
  vi.unstubAllGlobals();
});

describe("initArtifactCapture on a recognised console", () => {
  it("asks the service worker to inject the hook and posts the adapter's URL patterns", async () => {
    await loadModule();
    expect(sendMessage).toHaveBeenCalledWith({ kind: "ensure_hook" });
    const configs = configPosts() as { patterns: string[] }[];
    expect(configs.length).toBeGreaterThan(0);
    expect(configs[0].patterns).toContain("/api/v1/GetTable");
    expect(status().detectedAdapterId).toBe("velociraptor");
  });

  it("re-posts the config when the hook announces it is ready", async () => {
    await loadModule();
    const before = configPosts().length;
    dispatchPage(window, { source: DFIR_READY_MSG });
    expect(configPosts().length).toBe(before + 1);
  });

  it("does nothing on an unrecognised page", async () => {
    await loadModule("https://example.test/");
    expect(sendMessage).not.toHaveBeenCalled();
    expect(configPosts()).toEqual([]);
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body: GET_TABLE_BODY });
    await flush();
    expect(status().rowCount).toBe(0);
  });
});

describe("page → content capture messages (#430 boundary)", () => {
  it("ingests rows from a capture message whose source is this window", async () => {
    await loadModule();
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body: GET_TABLE_BODY });
    await flush();
    expect(status().rowCount).toBe(2);
  });

  it("ignores a capture message that did not come from this window", async () => {
    await loadModule();
    dispatchPage({}, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body: GET_TABLE_BODY });
    dispatchPage(null, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body: GET_TABLE_BODY });
    await flush();
    expect(status().rowCount).toBe(0);
  });

  it("accepts a body exactly at the receiver-side cap", async () => {
    await loadModule();
    const body = GET_TABLE_BODY + " ".repeat(MAX_CAPTURE_BODY - GET_TABLE_BODY.length);
    expect(body.length).toBe(MAX_CAPTURE_BODY);
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body });
    await flush();
    expect(status().rowCount).toBe(2);
  });

  it("rejects a body one character over the cap, even though it would otherwise decode", async () => {
    await loadModule();
    // Valid JSON padded with whitespace the decoder trims away, so only the cap stops it.
    const body = GET_TABLE_BODY + " ".repeat(MAX_CAPTURE_BODY + 1 - GET_TABLE_BODY.length);
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body });
    await flush();
    expect(status().rowCount).toBe(0);
  });

  it.each([
    ["a non-string body", { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body: { rows: [] } }],
    ["null data", null],
    ["data without a source", { url: "/api/v1/GetTable", body: GET_TABLE_BODY }],
    ["a non-string source", { source: 7, body: GET_TABLE_BODY }],
    ["an unrelated source", { source: "something-else", body: GET_TABLE_BODY }],
  ])("ignores %s without throwing", async (_label, data) => {
    await loadModule();
    expect(() => dispatchPage(window, data)).not.toThrow();
    await flush();
    expect(status().rowCount).toBe(0);
  });
});

describe("setArtifactCaptureEnabled", () => {
  it("disabling clears the hook's patterns and stops ingesting captures", async () => {
    const mod = await loadModule();
    mod.setArtifactCaptureEnabled(false);
    const last = configPosts().at(-1) as { patterns: string[] };
    expect(last.patterns).toEqual([]);
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body: GET_TABLE_BODY });
    await flush();
    expect(status().rowCount).toBe(0);
    expect(status().activeLabel).toBeNull();
  });

  it("a popup override while disabled returns the status unchanged", async () => {
    const mod = await loadModule();
    mod.setArtifactCaptureEnabled(false);
    const before = status();
    let response: CaptureStatusResult | undefined;
    const keepOpen = extensionListener?.(
      { kind: "set_adapter_override", overrideAdapterId: "splunk" },
      {},
      (r: CaptureStatusResult) => { response = r; },
    );
    expect(keepOpen).toBe(true);
    expect(response).toEqual(before);
    expect(response?.activeLabel).toBeNull();
  });

  it("re-enabling restores capture on the detected adapter", async () => {
    const mod = await loadModule();
    mod.setArtifactCaptureEnabled(false);
    mod.setArtifactCaptureEnabled(true);
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body: GET_TABLE_BODY });
    await flush();
    expect(status().rowCount).toBe(2);
  });
});

// #3218: an empty result must replace the previous rows, so Push never sends rows the screen no
// longer shows, and it must not fall back to scraping the page (which would pick the flow list).
describe("an empty Velociraptor result (#3218)", () => {
  const BTN = "dfir-companion-push-btn";
  const EMPTY = JSON.stringify({ columns: ["Name", "Pid"], rows: [] });

  function button(): FakeElement {
    const b = elements.get(BTN);
    if (!b) throw new Error("no push button");
    return b;
  }

  async function click(): Promise<void> {
    const calls = (button().addEventListener as ReturnType<typeof vi.fn>).mock.calls;
    const handler = calls.find((c) => c[0] === "click")?.[1] as (() => Promise<void>) | undefined;
    if (!handler) throw new Error("no click handler");
    await handler();
  }

  async function capture(body: string): Promise<void> {
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url: "/api/v1/GetTable", body });
    await flush();
  }

  it.each([
    ["rows: []", EMPTY],
    ["no rows field", JSON.stringify({ columns: ["Name", "Pid"] })],
  ])("clears the previous rows on an empty result (%s)", async (_label, empty) => {
    await loadModule();
    await capture(GET_TABLE_BODY);
    expect(status().rowCount).toBe(2);
    expect(button().textContent).toContain("Push 2");
    await capture(empty);
    expect(status().rowCount).toBe(0);
    expect(button().textContent).not.toContain("Push 2");
    expect(button().textContent).toContain("No Velociraptor rows");
  });

  it.each([
    ["an empty flow list", JSON.stringify({ columns: ["State", "FlowId", "Artifacts"], rows: [] })],
    ["an empty value facet", JSON.stringify({ columns: ["value", "idx", "c"], rows: [] })],
    ["a body with no columns", JSON.stringify({})],
  ])("keeps the previous rows on %s", async (_label, internal) => {
    await loadModule();
    await capture(GET_TABLE_BODY);
    await capture(internal);
    expect(status().rowCount).toBe(2);
  });

  it("Push after an empty result sends nothing and does not scrape the page", async () => {
    await loadModule();
    await capture(GET_TABLE_BODY);
    await capture(EMPTY);
    sendMessage.mockClear();
    await click();
    expect(button().textContent).toBe("No results found on this page");
    expect(sendMessage.mock.calls.some((c) => (c[0] as { kind?: string }).kind === "push_artifact")).toBe(false);
  });

  it("a later non-empty result replaces the empty state", async () => {
    await loadModule();
    await capture(EMPTY);
    await capture(GET_TABLE_BODY);
    expect(status().rowCount).toBe(2);
    expect(button().textContent).toContain("Push 2");
  });
});

// #3249: a slow response to an older query never replaces a newer one, and moving to another
// Velociraptor page clears the rows of the page left behind.
describe("request order and Velociraptor route changes (#3249)", () => {
  const RESULTS_URL = `${VELOCIRAPTOR_URL}#/collected/C.1/F.1/results`;
  const THREE_ROWS = JSON.stringify({
    columns: ["Name", "Pid"],
    rows: [{ cell: ["a.exe", "1"] }, { cell: ["b.exe", "2"] }, { cell: ["c.exe", "3"] }],
  });
  const EMPTY = JSON.stringify({ columns: ["Name", "Pid"], rows: [] });
  const FLOW_LIST = JSON.stringify({
    columns: ["State", "FlowId", "Artifacts"],
    rows: [{ cell: ["FINISHED", "F.1", "Windows.System.Pslist"] }],
  });

  async function stamped(body: string, startedAt?: number, url = "/api/v1/GetTable"): Promise<void> {
    dispatchPage(window, { source: DFIR_CAPTURE_MSG, url, body, ...(startedAt === undefined ? {} : { startedAt }) });
    await flush();
  }

  function navigate(hash: string): void {
    fakeLocation.href = `${fakeLocation.href.split("#")[0]}${hash}`;
    if (!hashListener) throw new Error("no hashchange listener registered");
    hashListener();
  }

  it("keeps the newer rows when an older request's response arrives last", async () => {
    await loadModule();
    await stamped(GET_TABLE_BODY, 200);
    await stamped(THREE_ROWS, 100);
    expect(status().rowCount).toBe(2);
  });

  it("keeps a newer empty result over a late older response", async () => {
    await loadModule();
    await stamped(GET_TABLE_BODY, 100);
    await stamped(EMPTY, 200);
    expect(status().rowCount).toBe(0);
    await stamped(THREE_ROWS, 150);
    expect(status().rowCount).toBe(0);
  });

  it("lets the last unstamped message win, as before", async () => {
    await loadModule();
    await stamped(THREE_ROWS);
    await stamped(GET_TABLE_BODY);
    expect(status().rowCount).toBe(2);
  });

  it("does not let an ignored internal table move the order", async () => {
    await loadModule();
    await stamped(FLOW_LIST, 300);
    await stamped(GET_TABLE_BODY, 200);
    expect(status().rowCount).toBe(2);
  });

  it("clears the rows when the analyst moves to another Velociraptor page", async () => {
    await loadModule(RESULTS_URL);
    await stamped(GET_TABLE_BODY, 100);
    navigate("#/host/C.1");
    expect(status().rowCount).toBe(0);
    expect(elements.get("dfir-companion-push-btn")?.textContent).not.toContain("Push 2");
    await stamped(THREE_ROWS, 150); // started before the navigation
    expect(status().rowCount).toBe(0);
  });

  it("does not clear when only the part after ? changes", async () => {
    await loadModule(`${RESULTS_URL}?page=1`);
    await stamped(GET_TABLE_BODY, 100);
    navigate("#/collected/C.1/F.1/results?page=2");
    expect(status().rowCount).toBe(2);
  });

  it("does not clear on a hash change for a console with no route key", async () => {
    await loadModule("https://so.example.test/#/hunt?q=*");
    const so = JSON.stringify({
      events: [{ id: "1", timestamp: "2026-01-01T00:00:00Z", payload: { "process.name": "a" } }],
    });
    await stamped(so, 100, "https://so.example.test/api/events/");
    expect(status().rowCount).toBe(1);
    navigate("#/alerts");
    expect(status().rowCount).toBe(1);
  });
});
