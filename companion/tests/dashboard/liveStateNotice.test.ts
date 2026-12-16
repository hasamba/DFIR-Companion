// #2615: the live socket pushes a small state-changed notice, not the whole case. The page answers
// it with the paged GET /cases/:id/state it already uses, bounded and debounced, and feeds the reply
// to the same `state` handler a full push used to reach. A legacy full `state` frame still renders.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { createLanePool, runPanelLoaders } from "../../../public/js/case-load-progress.js";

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
}

type LiveMsg = { type: string; state?: { caseId?: string; v?: string } };
interface LiveApi {
  openCaseSocket: (caseId: string, onMessage: (msg: LiveMsg) => void) => void;
  closeCaseSocket: () => void;
}
interface Pending {
  url: string;
  init: { signal?: AbortSignal; busyRetry?: boolean } | undefined;
  resolve: (body: unknown) => void;
  fail: (status: number) => void;
  busy: (retryAfterSeconds: number) => void; // 503 + X-DFIR-Server-Busy, as the heavy-read gate answers
}

const BUSY_STATUS = "server busy — waiting for the case state";

const DEBOUNCE_MS = 250;

function harness() {
  FakeSocket.made = [];
  const requests: Pending[] = [];
  const messages: LiveMsg[] = [];
  const status = { textContent: "" }; // the #status line the connection notice writes to
  const api = loadDashboardModule<LiveApi>("dashboard-live-socket.js", [], {
    document: {
      visibilityState: "visible",
      getElementById: (id: string) => (id === "status" ? status : null),
      addEventListener: () => {},
    },
    location: { protocol: "http:", host: "127.0.0.1:4773" },
    WebSocket: FakeSocket,
    ws: null,
    activeCaseId: "INC-1",
    refreshAiState: () => {},
    loadJobs: () => {},
    fetch: (url: string, init?: Pending["init"]) =>
      new Promise((res) => {
        requests.push({
          url,
          init,
          resolve: (body) => res({ ok: true, json: () => Promise.resolve(body) }),
          fail: (status) => res({ ok: false, status, json: () => Promise.reject(new Error("no")) }),
          busy: (seconds) =>
            res({
              ok: false,
              status: 503,
              headers: {
                get: (name: string) =>
                  name === "X-DFIR-Server-Busy" ? "1" : name === "Retry-After" ? String(seconds) : null,
              },
              json: () => Promise.resolve({ error: "server busy — retry shortly" }),
            }),
        });
      }),
    setTimeout: (fn: () => void, ms: number) => globalThis.setTimeout(fn, ms),
    clearTimeout: (id: unknown) => globalThis.clearTimeout(id as number),
    setInterval: (fn: () => void, ms: number) => globalThis.setInterval(fn, ms),
    clearInterval: (id: unknown) => globalThis.clearInterval(id as number),
    AbortController,
  });
  api.openCaseSocket("INC-1", (m) => messages.push(m));
  const sock = FakeSocket.made[0];
  sock.open();
  return { api, sock, requests, messages, status };
}

const notice = (version: number, caseId = "INC-1") => ({ type: "state_changed", caseId, version });
const stateReads = (r: Pending[]) => r.filter((p) => p.url === "/cases/INC-1/state");

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("a state-changed notice (#2615)", () => {
  it("makes one state read and hands the reply to the state handler", async () => {
    const h = harness();
    h.sock.push(notice(1));
    expect(h.requests).toHaveLength(0); // debounced, not instant
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(1);
    h.requests[0].resolve({ caseId: "INC-1", v: "one" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages).toEqual([{ type: "state", state: { caseId: "INC-1", v: "one" } }]);
  });

  it("does not forward the notice itself to the handler", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(h.messages.some((m) => m.type === "state_changed")).toBe(false);
  });

  it("bounds a burst: one read in flight, one pending, never a stack", async () => {
    const h = harness();
    for (let i = 1; i <= 5; i++) h.sock.push(notice(i));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(1);
    // More notices while that read is out: debounce fires, but the read waits for the first.
    for (let i = 6; i <= 20; i++) h.sock.push(notice(i));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS * 4);
    expect(stateReads(h.requests)).toHaveLength(1);
    h.requests[0].resolve({ caseId: "INC-1", v: "a" });
    await vi.advanceTimersByTimeAsync(0);
    expect(stateReads(h.requests)).toHaveLength(2); // exactly one catch-up read, not fifteen
    h.requests[1].resolve({ caseId: "INC-1", v: "b" });
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS * 4);
    expect(stateReads(h.requests)).toHaveLength(2);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["a", "b"]);
  });

  it("drops a reply for another case", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    h.requests[0].resolve({ caseId: "INC-2", v: "wrong" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages).toEqual([]);
  });

  it("ignores a notice for another case and a version already covered", async () => {
    const h = harness();
    h.sock.push(notice(1, "INC-2"));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(h.requests).toHaveLength(0);
    h.sock.push(notice(3));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    h.requests[0].resolve({ caseId: "INC-1", v: "x" });
    await vi.advanceTimersByTimeAsync(0);
    h.sock.push(notice(2)); // reordered: the read above already covered it
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(1);
  });

  it("drops a reply that lands after a newer full push", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    h.sock.push({ type: "state", state: { caseId: "INC-1", v: "newer" } });
    h.requests[0].resolve({ caseId: "INC-1", v: "older" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["newer"]);
  });

  it("drops a reply that lands after a case switch", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    h.api.closeCaseSocket();
    h.requests[0].resolve({ caseId: "INC-1", v: "late" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages).toEqual([]);
  });

  it("still renders a legacy full state frame", () => {
    const h = harness();
    h.sock.push({ type: "state", state: { caseId: "INC-1", v: "legacy" } });
    expect(h.messages).toEqual([{ type: "state", state: { caseId: "INC-1", v: "legacy" } }]);
    expect(h.requests).toHaveLength(0);
  });

  it("retries a failed read with backoff until the notice is covered", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    h.requests[0].fail(500);
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages).toEqual([]);
    expect(stateReads(h.requests)).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1000); // first backoff step
    expect(stateReads(h.requests)).toHaveLength(2);
    h.requests[1].resolve({ caseId: "INC-1", v: "recovered" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["recovered"]);
    await vi.advanceTimersByTimeAsync(60000);
    expect(stateReads(h.requests)).toHaveLength(2); // covered: no more retries
  });

  it("gives up after bounded retries but a later notice still reads", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    for (let i = 0; i < 5; i++) {
      h.requests[i].fail(500);
      await vi.advanceTimersByTimeAsync(40000);
    }
    expect(stateReads(h.requests)).toHaveLength(5);
    h.sock.push(notice(2));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(6);
  });

  it("a read left pending across a socket replacement does not block the new session", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(1);
    h.api.openCaseSocket("INC-1", (m) => h.messages.push(m));
    const sock2 = FakeSocket.made[1];
    sock2.open();
    sock2.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(2);
    h.requests[1].resolve({ caseId: "INC-1", v: "new" });
    await vi.advanceTimersByTimeAsync(0);
    h.requests[0].resolve({ caseId: "INC-1", v: "old" }); // the retired read finishing late
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["new"]);
    sock2.push(notice(2)); // the old completion must not have left in-flight state behind
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(3);
  });

  it("times out a read that never settles and a later notice still refreshes", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    await vi.advanceTimersByTimeAsync(300000); // hard ceiling (#3677): counted as a failure, retry follows
    await vi.advanceTimersByTimeAsync(1000);
    expect(stateReads(h.requests)).toHaveLength(2);
    h.requests[1].resolve({ caseId: "INC-1", v: "after-timeout" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["after-timeout"]);
    h.requests[0].resolve({ caseId: "INC-1", v: "very-late" }); // the timed-out read answering
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages).toHaveLength(1);
  });

  it("clears the unavailable banner once a read recovers after a give-up", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    for (let i = 0; i < 5; i++) {
      h.requests[i].fail(500);
      await vi.advanceTimersByTimeAsync(40000);
    }
    expect(h.status.textContent).toMatch(/^live updates unavailable/);
    h.sock.push(notice(2));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    h.requests[5].resolve({ caseId: "INC-1", v: "recovered" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["recovered"]);
    expect(h.status.textContent).toBe("connected (live)");
  });

  it("a read that lands after the socket closed does not overwrite the disconnected status", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    for (let i = 0; i < 5; i++) {
      h.requests[i].fail(500);
      await vi.advanceTimersByTimeAsync(40000);
    }
    h.sock.push(notice(2));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(h.requests).toHaveLength(6);
    h.sock.readyState = FakeSocket.CLOSED;
    h.sock.onclose?.();
    expect(h.status.textContent).toBe("disconnected — reconnecting…");
    h.requests[5].resolve({ caseId: "INC-1", v: "late" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.status.textContent).toBe("disconnected — reconnecting…");
  });
});

// #3677: a large case's state read can wait over 20 s for memory on the server. Aborting it gave up its
// place in the server's queue, and five of those painted "unavailable" although the server was alive.
describe("a slow or busy server is not reported as a failure (#3677)", () => {
  async function firstRead() {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    return h;
  }
  const last = (h: ReturnType<typeof harness>) => stateReads(h.requests)[stateReads(h.requests).length - 1];

  it("keeps a read open past 20 s, says the server is busy, and clears it when the read lands", async () => {
    const h = await firstRead();
    h.status.textContent = "connected (live)";
    await vi.advanceTimersByTimeAsync(20000);
    expect(h.status.textContent).toBe(BUSY_STATUS);
    expect(h.requests[0].init?.signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(60000);
    expect(stateReads(h.requests)).toHaveLength(1); // no abort, no second read joining the queue
    h.requests[0].resolve({ caseId: "INC-1", v: "slow" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["slow"]);
    expect(h.status.textContent).toBe("connected (live)");
  });

  it("owns its busy retries: the page-wide busy wrapper is told not to retry the read", async () => {
    const h = await firstRead();
    expect(h.requests[0].init?.busyRetry).toBe(false);
  });

  it("never gives up on a server that keeps answering busy, and recovers when a read lands", async () => {
    const h = await firstRead();
    for (let i = 0; i < 8; i++) {
      last(h).busy(2);
      await vi.advanceTimersByTimeAsync(0);
      expect(h.status.textContent).toBe(BUSY_STATUS);
      await vi.advanceTimersByTimeAsync(40000);
    }
    expect(stateReads(h.requests)).toHaveLength(9);
    last(h).resolve({ caseId: "INC-1", v: "finally" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["finally"]);
    expect(h.status.textContent).toBe("connected (live)");
  });

  it("honours Retry-After, and a notice during that wait does not jump the queue", async () => {
    const h = await firstRead();
    h.requests[0].busy(10);
    await vi.advanceTimersByTimeAsync(0);
    h.sock.push(notice(2));
    await vi.advanceTimersByTimeAsync(9000);
    expect(stateReads(h.requests)).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(10000); // 10 s plus at most 50% jitter
    expect(stateReads(h.requests)).toHaveLength(2);
  });

  it("still says unavailable after five hard timeouts", async () => {
    const h = await firstRead();
    for (let i = 0; i < 5; i++) {
      const read = last(h);
      await vi.advanceTimersByTimeAsync(300000);
      expect(read.init?.signal?.aborted).toBe(true);
      await vi.advanceTimersByTimeAsync(40000);
    }
    expect(h.status.textContent).toMatch(/^live updates unavailable/);
  });

  it("a busy status gives way to disconnected, and nothing late overwrites it", async () => {
    const h = await firstRead();
    h.requests[0].busy(2);
    await vi.advanceTimersByTimeAsync(0);
    expect(h.status.textContent).toBe(BUSY_STATUS);
    h.sock.readyState = FakeSocket.CLOSED;
    h.sock.onclose?.();
    expect(h.status.textContent).toBe("disconnected — reconnecting…");
    await vi.advanceTimersByTimeAsync(500); // the busy retry was retired with the session
    expect(h.status.textContent).toBe("disconnected — reconnecting…");
  });

  it("does not overwrite a status message that is not about the connection", async () => {
    const h = await firstRead();
    h.status.textContent = "Report written to report.md";
    h.requests[0].busy(2);
    await vi.advanceTimersByTimeAsync(20000);
    expect(h.status.textContent).toBe("Report written to report.md");
  });

  it("a reply for another case does not clear the busy status", async () => {
    const h = await firstRead();
    h.requests[0].busy(2);
    await vi.advanceTimersByTimeAsync(40000);
    last(h).resolve({ caseId: "INC-2", v: "wrong" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.status.textContent).toBe(BUSY_STATUS);
  });

  it("a reconnect catch-up that is answered busy keeps trying instead of dropping the state", async () => {
    const h = harness();
    h.sock.readyState = FakeSocket.CLOSED;
    h.sock.onclose?.();
    await vi.advanceTimersByTimeAsync(1000); // reconnect backoff
    const sock2 = FakeSocket.made[1];
    sock2.open();
    await vi.advanceTimersByTimeAsync(2000); // catch-up settle
    expect(stateReads(h.requests)).toHaveLength(1);
    h.requests.find((p) => p.url === "/cases/INC-1/state")!.busy(2);
    await vi.advanceTimersByTimeAsync(0);
    expect(h.status.textContent).toBe(BUSY_STATUS);
    await vi.advanceTimersByTimeAsync(40000);
    expect(stateReads(h.requests)).toHaveLength(2);
    last(h).resolve({ caseId: "INC-1", v: "caught-up" });
    await vi.advanceTimersByTimeAsync(0);
    // The catch-up also replays one bare message per other panel type; only `state` matters here.
    expect(h.messages.filter((m) => m.type === "state").map((m) => m.state?.v)).toEqual(["caught-up"]);
    expect(h.status.textContent).toBe("connected (live)");
  });

  it("a reconnect catch-up that fails is retried instead of dropping the state", async () => {
    const h = harness();
    h.sock.readyState = FakeSocket.CLOSED;
    h.sock.onclose?.();
    await vi.advanceTimersByTimeAsync(1000);
    FakeSocket.made[1].open();
    await vi.advanceTimersByTimeAsync(2000);
    stateReads(h.requests)[0].fail(500);
    await vi.advanceTimersByTimeAsync(1000); // the first error backoff step
    expect(stateReads(h.requests)).toHaveLength(2);
    last(h).resolve({ caseId: "INC-1", v: "after-error" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.filter((m) => m.type === "state").map((m) => m.state?.v)).toEqual(["after-error"]);
  });
});

// #3679: the reconnect catch-up's state read used to be a bare request beside the notice loop — no
// time limit, no retry when it hung, and a notice could start a second read next to it.
describe("the reconnect catch-up's state read shares the notice read loop (#3679)", () => {
  async function reconnected() {
    const h = harness();
    h.sock.readyState = FakeSocket.CLOSED;
    h.sock.onclose?.();
    await vi.advanceTimersByTimeAsync(1000); // reconnect backoff
    const sock2 = FakeSocket.made[1];
    sock2.open();
    await vi.advanceTimersByTimeAsync(2000); // catch-up settle
    return { ...h, sock2 };
  }
  const states = (h: ReturnType<typeof harness>) =>
    h.messages.filter((m) => m.type === "state").map((m) => m.state?.v);

  it("a catch-up read that never answers says the server is busy, is retried, and recovers", async () => {
    const h = await reconnected();
    expect(stateReads(h.requests)).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(20000);
    expect(h.status.textContent).toBe(BUSY_STATUS);
    expect(stateReads(h.requests)[0].init?.signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(280000); // the hard ceiling
    expect(stateReads(h.requests)[0].init?.signal?.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(1000); // first error backoff step
    expect(stateReads(h.requests)).toHaveLength(2);
    stateReads(h.requests)[1].resolve({ caseId: "INC-1", v: "caught-up" });
    await vi.advanceTimersByTimeAsync(0);
    expect(states(h)).toEqual(["caught-up"]);
    expect(h.status.textContent).toBe("connected (live)");
  });

  it("a notice while the catch-up read is out waits for it instead of reading beside it", async () => {
    const h = await reconnected();
    expect(stateReads(h.requests)).toHaveLength(1);
    h.sock2.push(notice(5));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS * 4);
    expect(stateReads(h.requests)).toHaveLength(1);
    stateReads(h.requests)[0].resolve({ caseId: "INC-1", v: "catch-up" });
    await vi.advanceTimersByTimeAsync(0);
    expect(stateReads(h.requests)).toHaveLength(2); // one more read for the notice, after
    stateReads(h.requests)[1].resolve({ caseId: "INC-1", v: "notice" });
    await vi.advanceTimersByTimeAsync(0);
    expect(states(h)).toEqual(["catch-up", "notice"]);
  });

  it("a catch-up that starts while a notice read is out does not add a second read beside it", async () => {
    const h = harness();
    h.sock.readyState = FakeSocket.CLOSED;
    h.sock.onclose?.();
    await vi.advanceTimersByTimeAsync(1000);
    const sock2 = FakeSocket.made[1];
    sock2.open();
    sock2.push(notice(7));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    expect(stateReads(h.requests)).toHaveLength(1); // the notice's read
    await vi.advanceTimersByTimeAsync(2000); // catch-up runs while it is out
    expect(stateReads(h.requests)).toHaveLength(1);
    stateReads(h.requests)[0].resolve({ caseId: "INC-1", v: "notice" });
    await vi.advanceTimersByTimeAsync(0);
    expect(stateReads(h.requests)).toHaveLength(2); // the catch-up's read, after
  });

  it("a reply for another case is retried instead of ending the refresh", async () => {
    const h = harness();
    h.sock.push(notice(1));
    await vi.advanceTimersByTimeAsync(DEBOUNCE_MS);
    stateReads(h.requests)[0].resolve({ caseId: "INC-2", v: "wrong" });
    await vi.advanceTimersByTimeAsync(1000);
    expect(stateReads(h.requests)).toHaveLength(2);
    stateReads(h.requests)[1].resolve({ caseId: "INC-1", v: "right" });
    await vi.advanceTimersByTimeAsync(0);
    expect(h.messages.map((m) => m.state?.v)).toEqual(["right"]);
  });
});

// #3679 code review: the catch-up's state read carries its own abort signal. If the 5-minute ceiling
// fires while the request is still queued for a lane, the queued waiter must not leak the lane when
// it is finally granted — the aborted request is never put on the wire and the lane comes back.
describe("a catch-up state read aborted while queued for a lane (#3679)", () => {
  it("is never sent and hands its lane back", async () => {
    const realFetch = globalThis.fetch;
    const sent: string[] = [];
    let releaseHold: () => void = () => {};
    globalThis.fetch = ((url: string, init?: { signal?: AbortSignal }) => {
      if (init?.signal?.aborted) return Promise.reject(new DOMException("aborted", "AbortError"));
      sent.push(url);
      if (url === "/hold") return new Promise((res) => (releaseHold = () => res(new Response("{}"))));
      return Promise.resolve(new Response("{}"));
    }) as typeof fetch;
    try {
      const lanes = createLanePool(1);
      const runCtl = new AbortController();
      const readCtl = new AbortController(); // the live loop's own per-read controller
      let readFailed = false;
      runPanelLoaders(
        [
          ["hold", () => fetch("/hold").then((r) => r.json())],
          [
            "state",
            () =>
              fetch("/cases/INC-1/state", { signal: readCtl.signal }).catch(() => {
                readFailed = true;
              }),
          ],
        ],
        undefined,
        { lanes, concurrency: 4, signal: runCtl.signal },
      );
      expect(lanes.snapshot()).toEqual({ cap: 1, running: 1, waiting: 1 });
      readCtl.abort(); // the hard ceiling fires while the read is still queued
      releaseHold();
      await vi.advanceTimersByTimeAsync(0);
      await vi.advanceTimersByTimeAsync(0);
      expect(readFailed).toBe(true);
      expect(sent).toEqual(["/hold"]); // the aborted read never reached the wire
      expect(lanes.snapshot()).toEqual({ cap: 1, running: 0, waiting: 0 });
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});
