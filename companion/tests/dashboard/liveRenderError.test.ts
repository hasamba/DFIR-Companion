// #3226: a renderer that throws on a live update used to be swallowed by the state read's catch,
// which also skipped the rest of settle() — a notice that arrived during the read was dropped, and
// the dashboard froze with nothing on screen. The legacy full-frame path threw uncaught. Both now
// log once, show a sticky "panels may be out of date — Reload" note, and keep the live loop going.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

class FakeSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static made: FakeSocket[] = [];
  readyState = FakeSocket.CONNECTING;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  constructor(public url: string) {
    FakeSocket.made.push(this);
  }
  close() {
    this.readyState = FakeSocket.CLOSED;
  }
  open() {
    this.readyState = FakeSocket.OPEN;
    this.onopen?.();
  }
  push(msg: unknown) {
    this.onmessage?.({ data: JSON.stringify(msg) });
  }
  /** The connection dropped: the page reconnects and, once the new socket settles, catches up. */
  drop() {
    this.readyState = FakeSocket.CLOSED;
    this.onclose?.();
  }
}

type LiveMsg = { type: string; state?: { caseId?: string; v?: string } };
type CatchUpCtx = { source: string; ran: Set<string> };
interface LiveApi {
  openCaseSocket: (caseId: string, onMessage: (msg: LiveMsg, ctx?: CatchUpCtx) => void) => void;
}
interface Pending {
  url: string;
  resolve: (body: unknown) => void;
}
interface NoteEl {
  id: string;
  className: string;
  textContent: string;
  hidden: boolean;
  children: { textContent: string; listeners: Record<string, () => void> }[];
  setAttribute: (k: string, v: string) => void;
  appendChild: (c: { textContent: string; listeners?: Record<string, () => void> }) => void;
}

const DEBOUNCE_MS = 250;

function setup(onMessage: (msg: LiveMsg, ctx?: CatchUpCtx) => void) {
  FakeSocket.made = [];
  const requests: Pending[] = [];
  const errors: unknown[][] = [];
  const els = new Map<string, NoteEl & { listeners: Record<string, () => void> }>();
  const reloads: number[] = [];
  const status = { textContent: "" };
  const make = () => {
    const el = {
      id: "",
      className: "",
      textContent: "",
      hidden: false,
      type: "",
      children: [] as { textContent: string; listeners: Record<string, () => void> }[],
      listeners: {} as Record<string, () => void>,
      setAttribute: () => {},
      addEventListener: (t: string, fn: () => void) => {
        el.listeners[t] = fn;
      },
      appendChild: (c: { textContent: string; listeners?: Record<string, () => void> }) => {
        el.children.push({ textContent: c.textContent, listeners: c.listeners || {} });
      },
    };
    return el;
  };
  const mod = loadDashboardModule<LiveApi>("dashboard-live-socket.js", [], {
    document: {
      visibilityState: "visible",
      getElementById: (id: string) => (id === "status" ? status : (els.get(id) ?? null)),
      addEventListener: () => {},
      createElement: make,
      createTextNode: (t: string) => ({ textContent: t }),
      body: {
        appendChild: (el: NoteEl & { listeners: Record<string, () => void> }) => {
          els.set(el.id, el);
        },
      },
    },
    location: { protocol: "http:", host: "127.0.0.1:4773", reload: () => reloads.push(1) },
    WebSocket: FakeSocket,
    ws: null,
    activeCaseId: "INC-1",
    refreshAiState: () => {},
    loadJobs: () => {},
    fetch: (url: string) =>
      new Promise((res) => {
        requests.push({ url, resolve: (body) => res({ ok: true, json: () => Promise.resolve(body) }) });
      }),
    setTimeout: (fn: () => void, ms: number) => globalThis.setTimeout(fn, ms),
    clearTimeout: (id: unknown) => globalThis.clearTimeout(id as number),
    setInterval: (fn: () => void, ms: number) => globalThis.setInterval(fn, ms),
    clearInterval: (id: unknown) => globalThis.clearInterval(id as number),
    AbortController,
  });
  vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => {
    errors.push(a);
  });
  mod.openCaseSocket("INC-1", onMessage);
  const sock = FakeSocket.made[0];
  sock.open();
  return { sock, requests, errors, els, reloads, status };
}

const notice = (version: number) => ({ type: "state_changed", caseId: "INC-1", version });
const stateReads = (r: Pending[]) => r.filter((p) => p.url === "/cases/INC-1/state");
const NOTE = "liveErrorNote";

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("a renderer throwing on a live update (#3226)", () => {
  it("keeps the notice loop going: a notice that arrived during the read still gets its read", async () => {
    const seen: string[] = [];
    let throwNext = true;
    const h = setup((m) => {
      seen.push(m.state?.v ?? m.type);
      if (throwNext) {
        throwNext = false;
        throw new Error("panel broke");
      }
    });
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(1);
    h.sock.push(notice(2)); // arrives while the first read is out
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    h.requests[0].resolve({ caseId: "INC-1", v: "a" });
    await vi.advanceTimersByTimeAsync(0);
    expect(stateReads(h.requests)).toHaveLength(2); // the pending re-read still ran
    h.requests[1].resolve({ caseId: "INC-1", v: "b" });
    await vi.advanceTimersByTimeAsync(0);
    expect(seen).toEqual(["a", "b"]); // the following good state still reached the handler
  });

  it("logs once and shows a sticky note with a Reload button", async () => {
    const h = setup(() => {
      throw new Error("panel broke");
    });
    for (let i = 1; i <= 3; i++) {
      h.sock.push(notice(i));
      await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
      h.requests[h.requests.length - 1].resolve({ caseId: "INC-1", v: String(i) });
      await vi.advanceTimersByTimeAsync(0);
    }
    expect(h.errors).toHaveLength(1);
    const note = h.els.get(NOTE);
    expect(note).toBeDefined();
    expect(note!.hidden).toBe(false);
    expect(note!.textContent).toMatch(/out of date/i);
    const button = note!.children.find((c) => c.textContent === "Reload");
    expect(button).toBeDefined();
    button!.listeners.click();
    expect(h.reloads).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(h.els.get(NOTE)!.hidden).toBe(false); // sticky: it does not time out
  });

  it("a legacy full state frame whose render throws is caught and shows the note", () => {
    const h = setup(() => {
      throw new Error("panel broke");
    });
    expect(() => h.sock.push({ type: "state", state: { caseId: "INC-1", v: "x" } })).not.toThrow();
    expect(h.errors).toHaveLength(1);
    expect(h.els.get(NOTE)).toBeDefined();
  });
});

// #3251: the reconnect catch-up called the handler directly, so a renderer that threw on the replay
// was swallowed with no note — and a throw on the replayed state also skipped the status recovery.
// It now goes through the same guarded delivery as every other live path, carrying its context.
describe("a renderer throwing on the reconnect catch-up (#3251)", () => {
  const CATCH_UP_SETTLE_MS = 2000;
  const RECONNECT_MS = 1000;

  async function reconnect(h: ReturnType<typeof setup>) {
    h.sock.drop();
    await vi.advanceTimersByTimeAsync(RECONNECT_MS);
    const next = FakeSocket.made[FakeSocket.made.length - 1];
    next.open();
    return next;
  }

  it("shows the note and still recovers the status when the replayed state throws", async () => {
    const h = setup((m, ctx) => {
      if (m.type === "state" && ctx?.source === "catch-up") throw new Error("panel broke");
    });
    const sock2 = await reconnect(h);
    // Make every notice read on the new socket fail until the page gives up and says so.
    sock2.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    await vi.advanceTimersByTimeAsync(CATCH_UP_SETTLE_MS); // the catch-up's state read is now out too
    const catchUpRead = stateReads(h.requests)[1];
    for (let i = 0; i < 5; i++) {
      const pending = stateReads(h.requests).filter((p) => p !== catchUpRead);
      pending[pending.length - 1].resolve(null);
      await vi.advanceTimersByTimeAsync(30_000);
    }
    expect(h.status.textContent).toMatch(/live updates unavailable/);
    catchUpRead.resolve({ caseId: "INC-1", v: "c" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.errors).toHaveLength(1);
    expect(h.els.get(NOTE)).toBeDefined();
    expect(h.status.textContent).toBe("connected (live)");
  });

  it("shows the note when one replayed panel type throws, and still delivers the others", async () => {
    const seen: string[] = [];
    const h = setup((m, ctx) => {
      if (ctx?.source !== "catch-up") return;
      seen.push(m.type);
      if (m.type === "comments_changed") throw new Error("comments panel broke");
    });
    await reconnect(h);
    await vi.advanceTimersByTimeAsync(CATCH_UP_SETTLE_MS);
    expect(h.errors).toHaveLength(1);
    expect(h.els.get(NOTE)).toBeDefined();
    expect(seen).toContain("comments_changed");
    expect(seen).toContain("activity_changed");
    expect(seen).toContain("pins_changed");
  });
});
