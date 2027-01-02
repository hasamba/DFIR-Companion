import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

// The dashboard's global fetch wrapper on a 401 (#3129). A case lock answers 401 {error:"locked"}
// and team auth answers 401 {error:"authentication required"}; only the second belongs on /login,
// and only when team auth is on — without it there is no /login route at all. The nonced inline
// wrapper hands the 401 to js/dashboard-case-unlock.js; both are run for real in one vm with
// stubbed browser globals.

const read = (rel: string): string => readFileSync(new URL(rel, import.meta.url), "utf8");
const html = read("../../../public/dashboard.html");
const unlockModule = read("../../../public/js/dashboard-case-unlock.js");

function inlineAuthScript(): string {
  const marker = "var nativeFetch = window.fetch.bind(window);";
  const at = html.indexOf(marker);
  expect(at, "the inline fetch wrapper must exist").toBeGreaterThan(-1);
  const start = html.lastIndexOf("<script nonce=", at);
  const open = html.indexOf(">", start) + 1;
  const end = html.indexOf("</script>", at);
  return html.slice(open, end);
}

interface Reply {
  status: number;
  body?: unknown;
}

function makeResponse(reply: Reply) {
  const text = reply.body === undefined ? "" : JSON.stringify(reply.body);
  const make = () => ({
    status: reply.status,
    ok: reply.status >= 200 && reply.status < 300,
    bodyUsed: false,
    clone: () => make(),
    json: async () => JSON.parse(text),
  });
  return make();
}

function harness(opts: { teamAuth: boolean; onScreenCase?: string; replies: Record<string, Reply> }) {
  const assigned: string[] = [];
  const replaced: string[] = [];
  const prompted: string[] = [];
  const handlers: Record<string, () => void> = {};
  const on = (id: string) => (_type: string, fn: () => void) => void (handlers[id] = fn);
  const overlay = {
    addEventListener: on("caseUnlockOverlay"),
    dataset: {} as Record<string, string>,
    classList: {
      open: false,
      add(cls: string) {
        if (cls !== "open") return;
        this.open = true;
        prompted.push(overlay.dataset.caseId);
      },
      remove(cls: string) {
        if (cls === "open") this.open = false;
      },
      contains(cls: string) {
        return cls === "open" && this.open;
      },
    },
  };
  const field = (id: string) => ({
    value: "",
    checked: false,
    textContent: "",
    focus: () => undefined,
    addEventListener: on(id),
  });
  const elements: Record<string, unknown> = {
    caseId: { value: opts.onScreenCase ?? "" },
    caseUnlockOverlay: overlay,
    cuPassword: field("cuPassword"),
    cuRemember: field("cuRemember"),
    cuMsg: field("cuMsg"),
    cuCaseLabel: field("cuCaseLabel"),
    cuUnlock: field("cuUnlock"),
    cuCancel: field("cuCancel"),
  };
  const nativeFetch = async (input: unknown) => {
    const path = new URL(String(input), "http://127.0.0.1:4773").pathname;
    if (path === "/auth/me") {
      return makeResponse({
        status: 200,
        body: opts.teamAuth
          ? { enabled: true, authenticated: true, csrfToken: "t", identity: { displayName: "A" } }
          : { enabled: false, authenticated: false },
      });
    }
    return makeResponse(opts.replies[path] ?? { status: 200, body: {} });
  };
  const window: Record<string, unknown> = { fetch: nativeFetch };
  const sandbox: Record<string, unknown> = {
    window,
    location: {
      href: "http://127.0.0.1:4773/dashboard",
      origin: "http://127.0.0.1:4773",
      pathname: "/dashboard",
      search: "",
      assign: (u: string) => assigned.push(u),
      replace: (u: string) => replaced.push(u),
    },
    document: {
      readyState: "complete",
      getElementById: (id: string) => elements[id] ?? null,
      addEventListener: () => undefined,
    },
    Request: class {},
    Headers,
    URL,
    Promise,
    Object,
    String,
    encodeURIComponent,
    decodeURIComponent,
  };
  runInNewContext(inlineAuthScript(), sandbox);
  runInNewContext(unlockModule, sandbox);
  const wrapped = window.fetch as (u: string, init?: unknown) => Promise<ReturnType<typeof makeResponse>>;
  (window.initCaseUnlock as () => void)();
  return {
    fetch: wrapped,
    assigned,
    replaced,
    prompted,
    cancel: () => handlers.cuCancel(),
    beginCaseSwitch: window.beginCaseSwitch as () => number,
  };
}

const LOCKED = { status: 401, body: { error: "locked", caseId: "c1" } };
const AUTH_REQUIRED = { status: 401, body: { error: "authentication required" } };

describe("dashboard fetch wrapper — 401 handling (#3129)", () => {
  it("a locked case without team auth prompts for the password once and never redirects", async () => {
    const h = harness({ teamAuth: false, onScreenCase: "c1", replies: { "/cases/c1/state": LOCKED } });
    await h.fetch("/cases/c1/state");
    await h.fetch("/cases/c1/state");
    expect(h.assigned).toEqual([]);
    expect(h.prompted).toEqual(["c1"]);
  });

  it("a locked case with team auth on does not redirect to /login either", async () => {
    const h = harness({ teamAuth: true, onScreenCase: "c1", replies: { "/cases/c1/state": LOCKED } });
    await h.fetch("/cases/c1/state");
    expect(h.assigned).toEqual([]);
    expect(h.prompted).toEqual(["c1"]);
  });

  it("a locked answer for a case that is not on screen opens no prompt", async () => {
    const h = harness({ teamAuth: false, onScreenCase: "c2", replies: { "/cases/c1/state": LOCKED } });
    await h.fetch("/cases/c1/state");
    expect(h.prompted).toEqual([]);
    expect(h.assigned).toEqual([]);
  });

  it("falls back to the case id in the URL when the locked body names none", async () => {
    const h = harness({
      teamAuth: false,
      onScreenCase: "c1",
      replies: { "/cases/c1/timeline": { status: 401, body: { error: "locked" } } },
    });
    await h.fetch("/cases/c1/timeline");
    expect(h.prompted).toEqual(["c1"]);
  });

  it("an expired team session still goes to /login with returnTo", async () => {
    const h = harness({ teamAuth: true, replies: { "/cases": AUTH_REQUIRED } });
    await h.fetch("/cases");
    expect(h.assigned).toEqual(["/login?returnTo=" + encodeURIComponent("/dashboard")]);
  });

  it("without team auth no 401 is ever sent to the missing /login route", async () => {
    const h = harness({ teamAuth: false, replies: { "/cases": AUTH_REQUIRED, "/x": { status: 401 } } });
    await h.fetch("/cases");
    await h.fetch("/x");
    expect(h.assigned).toEqual([]);
  });

  it("Cancel sticks: background polls for the same locked case do not reopen the prompt", async () => {
    const h = harness({ teamAuth: false, onScreenCase: "c1", replies: { "/cases/c1/jobs": LOCKED } });
    await h.fetch("/cases/c1/jobs");
    h.cancel();
    // The locked case is on screen, so Cancel takes it off: the page reloads with no case loaded.
    expect(h.replaced).toEqual(["/dashboard"]);
    // Until that reload lands, the panel fetches still in flight must not reopen the prompt.
    await h.fetch("/cases/c1/jobs");
    await h.fetch("/cases/c1/jobs");
    expect(h.prompted).toEqual(["c1"]);
    // A new Connect forgets the dismissal, so the case can be asked for again.
    h.beginCaseSwitch();
    await h.fetch("/cases/c1/jobs");
    expect(h.prompted).toEqual(["c1", "c1"]);
  });

  it("the caller can still read the locked body", async () => {
    const h = harness({ teamAuth: false, onScreenCase: "c1", replies: { "/cases/c1/state": LOCKED } });
    const res = await h.fetch("/cases/c1/state");
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ error: "locked", caseId: "c1" });
  });
});

describe("case password dialog — Save asks for the new password at once (#3129)", () => {
  const passwordModule = read("../../../public/js/dashboard-case-password.js");

  async function save(status: number) {
    const handlers: Record<string, () => unknown> = {};
    const el = (id: string, extra: Record<string, unknown> = {}) => ({
      value: "",
      textContent: "",
      disabled: false,
      style: {},
      classList: { add: () => undefined, remove: () => undefined },
      addEventListener: (_t: string, fn: () => unknown) => void (handlers[id] = fn),
      ...extra,
    });
    const ids = ["casePasswordBtn", "cpSave", "cpRemove", "cpCancel", "casePasswordOverlay", "cpMsg"];
    const elements: Record<string, unknown> = Object.fromEntries(ids.map((id) => [id, el(id)]));
    elements.caseId = el("caseId", { value: "c1" });
    elements.cpNewPassword = el("cpNewPassword", { value: "hunter22" });
    elements.cpConfirmPassword = el("cpConfirmPassword", { value: "hunter22" });
    const prompted: string[] = [];
    const window: Record<string, unknown> = {};
    const sandbox: Record<string, unknown> = {
      window,
      document: { getElementById: (id: string) => elements[id] ?? null },
      fetch: async () => ({ ok: status === 200, status, json: async () => ({}) }),
      promptCaseUnlock: (id: string) => prompted.push(id),
      loadCaseList: () => undefined,
      alert: () => undefined,
      JSON,
    };
    sandbox.DfirBusy = { hold: (_id: string, action: () => unknown) => action };
    runInNewContext(passwordModule, sandbox);
    (window.initCasePassword as () => void)();
    await handlers.cpSave();
    return prompted;
  }

  it("prompts for the password of the case just locked", async () => {
    expect(await save(200)).toEqual(["c1"]);
  });

  it("does not prompt when the password was not set", async () => {
    expect(await save(400)).toEqual([]);
  });
});
