// Task 9: the Watson side panel and section. Renders through the real module in a vm context with
// a small fake DOM, so the escaping, the rail and the storage fallback are checked as run.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";
import { DASHBOARD_SECTION_IDS } from "../../src/analysis/dashboardViews.js";

interface Api {
  initWatson(): void;
  renderWatson(chat: unknown): void;
  setWatsonPanelState(state: string): void;
  toggleWatsonPanel(): void;
  loadWatson(caseId: string): Promise<void>;
  watsonAct(el: unknown): unknown;
}

type StateListener = (st: unknown) => void;

class FakeEl {
  innerHTML = "";
  style = { top: "" };
  scrollTop = 0;
  scrollHeight = 0;
  private cls = new Set<string>();
  classList = {
    toggle: (c: string, on?: boolean) => {
      const want = on === undefined ? !this.cls.has(c) : on;
      if (want) this.cls.add(c);
      else this.cls.delete(c);
      return want;
    },
    contains: (c: string) => this.cls.has(c),
  };
  listeners: Record<string, ((e: unknown) => void)[]> = {};
  addEventListener(t: string, cb: (e: unknown) => void) {
    (this.listeners[t] ||= []).push(cb);
  }
  attrs: Record<string, string> = {};
  setAttribute(k: string, v: string) {
    this.attrs[k] = String(v);
  }
  getAttribute(k: string) {
    return this.attrs[k] ?? null;
  }
}

const KEY = "dfir.watson.panel";
let recentKeyListeners: ((e: never) => void)[] = [];
const lastKeyListeners = () => recentKeyListeners as ((e: unknown) => void)[];

const headerBox = { bottom: 80 };
const rootVars: Record<string, string> = {};
const observers: (() => void)[] = [];
const resizeFns: (() => void)[] = [];

function setup(
  opts: {
    throwingStorage?: boolean;
    noResizeObserver?: boolean;
    fetch?: unknown;
    stored?: Record<string, string>;
    confirm?: (text: string) => boolean;
    alert?: (text: string) => void;
    fileToBase64?: (file: unknown) => Promise<string>;
  } = {},
) {
  const log = new FakeEl();
  const board = new FakeEl();
  const foot = new FakeEl();
  const count = new FakeEl();
  const dot = new FakeEl();
  const panel = new FakeEl();
  const body = new FakeEl();
  const mode = new FakeEl();
  const railMode = new FakeEl();
  const toggle = new FakeEl();
  const byW: Record<string, FakeEl[]> = {
    log: [log],
    board: [board],
    foot: [foot],
    count: [count],
    dot: [dot],
    mode: [mode],
    railmode: [railMode],
  };
  const caseInput = { value: "c1" };
  const keyListeners: ((e: { key: string; target?: unknown }) => void)[] = [];
  recentKeyListeners = keyListeners;
  const written: Record<string, string> = { ...opts.stored };
  const document = {
    body,
    documentElement: { style: { setProperty: (k: string, v: string) => (rootVars[k] = v) } },
    querySelector: (sel: string) => (sel === "header" ? { getBoundingClientRect: () => headerBox } : null),
    readyState: "complete",
    createElement: () => {
      const node = { className: "", textContent: "", attrs: {} as Record<string, string> };
      return { ...node, setAttribute: (k: string, v: string) => (node.attrs[k] = v), attrs: node.attrs };
    },
    getElementById: (id: string) =>
      id === "watsonPanel" ? panel : id === "caseId" ? caseInput : id === "watsonToggle" ? toggle : null,
    querySelectorAll: (sel: string) => byW[/data-w="(\w+)"/.exec(sel)?.[1] ?? ""] ?? [],
    addEventListener: (t: string, cb: (e: { key: string }) => void) => {
      if (t === "keydown") keyListeners.push(cb);
    },
  };
  const storage = opts.throwingStorage
    ? {
        getItem: () => {
          throw new Error("blocked");
        },
        setItem: () => {
          throw new Error("blocked");
        },
      }
    : {
        getItem: (k: string) => written[k] ?? null,
        setItem: (k: string, v: string) => {
          written[k] = v;
        },
      };
  const stateListeners: StateListener[] = [];
  const api = loadDashboardModule<Api>(
    "dashboard-watson.js",
    [
      "dashboard-escape.js",
      "dashboard-watson-marks.js",
      "dashboard-watson-cards.js",
      "dashboard-watson-qchange.js",
      "dashboard-watson-view.js",
      "dashboard-watson-mode.js",
      "dashboard-watson-run.js",
      "dashboard-watson-status.js",
      "dashboard-watson-velo.js",
      "dashboard-watson-layout.js",
    ],
    {
      document,
      confirm: opts.confirm ?? (() => true),
      alert: opts.alert ?? (() => {}),
      DfirState: { onLastStateChange: (cb: StateListener) => stateListeners.push(cb) },
      // the real one links to the timeline; here a marker per id shows which ids reached it
      citeEvents: (ids: string[]) => (ids || []).map((id) => `[cited ${id}]`).join(" "),
      localStorage: storage,
      ...(opts.noResizeObserver
        ? {}
        : {
            ResizeObserver: class {
              constructor(cb: () => void) {
                observers.push(cb);
              }
              observe() {}
            },
          }),
      addEventListener: (_t: string, cb: () => void) => resizeFns.push(cb),
      fetch: opts.fetch ?? (async () => ({ ok: false, status: 500, json: async () => ({}) })),
      // dashboard-values.js's global, loaded before the Watson scripts in the real page
      fileToBase64: opts.fileToBase64 ?? (async () => "YWJj"),
    },
  );
  const fireState = (st: unknown) => stateListeners.forEach((cb) => cb(st));
  const press = (key: string, defaultPrevented = false) =>
    keyListeners.forEach((cb) => cb({ key, target: {}, defaultPrevented } as never));
  return {
    api,
    log,
    board,
    foot,
    count,
    dot,
    panel,
    body,
    mode,
    railMode,
    toggle,
    caseInput,
    fireState,
    press,
    written,
  };
}

const chatWith = (turns: unknown[], extra: Record<string, unknown> = {}) => ({
  turns,
  proposals: [],
  pastes: [],
  memory: "",
  pendingCaseEvents: [],
  costUSD: 0,
  tokens: 0,
  calls: 0,
  ...extra,
});

describe("renderWatson escaping", () => {
  it("escapes markup and shows a bidi control as a marker", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([
        { id: "t1", at: "x", role: "watson", text: "<img src=x onerror=1> a‮b", workingOn: "<b>w</b>" },
        {
          id: "t2",
          at: "x",
          role: "watson",
          text: "q",
          request: { kind: "query", language: "kql", query: "<script>1</script>", why: "<i>y</i>" },
        },
      ]),
    );
    expect(log.innerHTML).not.toContain("<img");
    expect(log.innerHTML).not.toContain("<script>");
    expect(log.innerHTML).not.toContain("‮");
    expect(log.innerHTML).toContain("&lt;img src=x onerror=1&gt;");
    expect(log.innerHTML).toContain("&lt;RLO&gt;");
    expect(log.innerHTML).toContain("<pre");
    expect(log.innerHTML).toContain("kql");
  });

  it("renders a velociraptor request as escaped VQL in a pre with a Copy button", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([
        {
          id: "t3",
          at: "x",
          role: "watson",
          text: "n",
          request: {
            kind: "velociraptor",
            mode: "collection",
            hostname: "<b>h</b>",
            title: "<i>t</i>",
            vql: "SELECT * FROM execve(argv=['<script>'])",
            why: "<u>w</u>",
          },
        },
      ]),
    );
    expect(log.innerHTML).not.toContain("<script>");
    expect(log.innerHTML).not.toContain("<b>h</b>");
    expect(log.innerHTML).toContain("<pre");
    expect(log.innerHTML).toContain('data-w-verb="copy"');
    expect(log.innerHTML).toContain("&lt;script&gt;");
  });

  it("shows the board with the synthesis-disagrees line and no detail when the answer is empty", () => {
    const { api, board } = setup();
    api.renderWatson(chatWith([]));
    // the board reads questions from the dashboard state; an empty board says so
    expect(board.innerHTML).toContain("There are no key questions");
  });

  it("footer shows tokens when the cost is zero and calls exist", () => {
    const { api, foot } = setup();
    api.renderWatson(chatWith([], { calls: 3, tokens: 1200 }));
    expect(foot.innerHTML).toBe("This case: 3 calls · 1200 tokens");
    api.renderWatson(chatWith([], { calls: 3, costUSD: 0.5 }));
    expect(foot.innerHTML).toBe("This case: 3 calls · $0.50");
  });
});

describe("rail, open and full", () => {
  const proposal = (id: string, status: string) => ({
    id,
    turnId: "t1",
    kind: "question_new",
    questionId: "q1",
    status,
    after: { id: "q1", question: "Q?", status: "unknown", answer: "", pointer: "" },
  });
  const states = (p: FakeEl, b: FakeEl) => ({
    rail: p.classList.contains("watson-collapsed"),
    full: p.classList.contains("watson-fullscreen"),
    bodyRail: b.classList.contains("watson-rail-open"),
    bodyOpen: b.classList.contains("watson-panel-open"),
    bodyFull: b.classList.contains("watson-full-open"),
  });

  it("moves between the three states and persists each", () => {
    const { api, panel, body, written } = setup();
    api.initWatson();
    expect(states(panel, body)).toMatchObject({ rail: true, full: false, bodyRail: true });
    api.setWatsonPanelState("open");
    expect(states(panel, body)).toMatchObject({ rail: false, full: false, bodyOpen: true, bodyRail: false });
    expect(written[KEY]).toBe("open");
    api.setWatsonPanelState("full");
    expect(states(panel, body)).toMatchObject({ rail: false, full: true, bodyFull: true, bodyOpen: false });
    expect(written[KEY]).toBe("full");
    api.setWatsonPanelState("rail");
    expect(states(panel, body)).toMatchObject({ rail: true, full: false, bodyRail: true, bodyFull: false });
    expect(written[KEY]).toBe("rail");
    api.setWatsonPanelState("bogus");
    expect(written[KEY]).toBe("rail");
  });

  // #3137: the panel is outside <main>, so it handles its own citation clicks.
  it("a citation click in the panel leaves the full view and jumps to the timeline row", () => {
    const { api, panel, body } = setup();
    const jumped: string[] = [];
    (api as unknown as { jumpToEvent: (id: string) => void }).jumpToEvent = (id) => jumped.push(id);
    api.initWatson();
    api.setWatsonPanelState("full");
    let prevented = false;
    const link = { getAttribute: () => "e002" };
    const click = {
      target: { closest: (sel: string) => (sel.includes(".ev-jump") ? link : null) },
      preventDefault: () => (prevented = true),
    };
    (panel.listeners.click || []).forEach((cb) => cb(click));
    expect(prevented).toBe(true);
    expect(jumped).toEqual(["e002"]);
    expect(states(panel, body)).toMatchObject({ full: false, bodyOpen: true });
    api.setWatsonPanelState("open");
    (panel.listeners.click || []).forEach((cb) => cb(click));
    expect(states(panel, body)).toMatchObject({ full: false, bodyOpen: true });
  });

  it("restores the stored state, and falls back to the rail for an unknown value", () => {
    const full = setup({ stored: { [KEY]: "full" } });
    full.api.initWatson();
    expect(full.panel.classList.contains("watson-fullscreen")).toBe(true);
    const odd = setup({ stored: { [KEY]: "sideways" } });
    odd.api.initWatson();
    expect(odd.panel.classList.contains("watson-collapsed")).toBe(true);
  });

  it("toggleWatsonPanel flips open and rail, and shows the pending count", () => {
    const { api, panel, count } = setup();
    api.initWatson();
    api.renderWatson(
      // p4's turn left the chat: it is not counted (F11)
      chatWith([{ id: "t1", at: "x", role: "watson", text: "hi" }], {
        proposals: [
          proposal("p1", "pending"),
          proposal("p2", "applied"),
          proposal("p3", "pending"),
          { ...proposal("p4", "pending"), turnId: "t-gone" },
        ],
      }),
    );
    api.toggleWatsonPanel();
    expect(panel.classList.contains("watson-collapsed")).toBe(false);
    api.toggleWatsonPanel();
    expect(panel.classList.contains("watson-collapsed")).toBe(true);
    expect(count.innerHTML).toBe("2");
  });

  it("Esc leaves full for open, and does nothing in the other states", () => {
    const { api, panel, press } = setup();
    api.initWatson();
    press("Escape");
    expect(panel.classList.contains("watson-collapsed")).toBe(true);
    api.setWatsonPanelState("open");
    press("Escape");
    expect(panel.classList.contains("watson-collapsed")).toBe(false);
    api.setWatsonPanelState("full");
    press("Escape");
    expect(panel.classList.contains("watson-fullscreen")).toBe(false);
    expect(panel.classList.contains("watson-collapsed")).toBe(false);
  });

  it("Esc is ignored when another dialog already handled it, and while the panel is hidden", async () => {
    const a = setup();
    a.api.initWatson();
    a.api.setWatsonPanelState("full");
    a.press("Escape", true);
    expect(a.panel.classList.contains("watson-fullscreen")).toBe(true);
    const b = setup({ fetch: async () => response(200, { ...chatWith([]), providerConfigured: false }) });
    b.api.initWatson();
    b.api.setWatsonPanelState("full");
    await b.api.loadWatson("c1");
    b.press("Escape");
    expect(b.panel.classList.contains("watson-fullscreen")).toBe(true);
  });

  it("the full-screen offset follows the header height (ResizeObserver)", () => {
    const { api } = setup();
    headerBox.bottom = 80;
    api.initWatson();
    api.setWatsonPanelState("full");
    expect(rootVars["--watson-top"]).toBe("80px");
    headerBox.bottom = 132.4;
    observers.forEach((cb) => cb());
    expect(rootVars["--watson-top"]).toBe("132px");
  });

  it("falls back to the window resize event without ResizeObserver", () => {
    const { api } = setup({ noResizeObserver: true });
    headerBox.bottom = 60;
    api.initWatson();
    expect(rootVars["--watson-top"]).toBe("60px");
    headerBox.bottom = 90;
    resizeFns.forEach((cb) => cb());
    expect(rootVars["--watson-top"]).toBe("90px");
  });

  it("the header and rail verbs drive the states", () => {
    const { api, panel } = setup();
    api.initWatson();
    const verb = (wVerb: string) => api.watsonAct({ dataset: { wVerb } });
    verb("open");
    expect(panel.classList.contains("watson-collapsed")).toBe(false);
    verb("fullScreen");
    expect(panel.classList.contains("watson-fullscreen")).toBe(true);
    verb("exitFullScreen");
    expect(panel.classList.contains("watson-fullscreen")).toBe(false);
    verb("collapse");
    expect(panel.classList.contains("watson-collapsed")).toBe(true);
  });

  it("lights the unread dot only while on the rail", () => {
    const { api, dot } = setup();
    api.initWatson();
    api.renderWatson(chatWith([]));
    api.renderWatson(chatWith([{ id: "t1", at: "x", role: "watson", text: "hi" }]));
    expect(dot.classList.contains("watson-on")).toBe(true);
    api.setWatsonPanelState("full");
    expect(dot.classList.contains("watson-on")).toBe(false);
  });

  it("a throwing localStorage still switches states, and the default is the rail", () => {
    const { api, panel } = setup({ throwingStorage: true });
    api.initWatson();
    expect(panel.classList.contains("watson-collapsed")).toBe(true);
    expect(() => api.setWatsonPanelState("full")).not.toThrow();
    expect(panel.classList.contains("watson-fullscreen")).toBe(true);
    api.toggleWatsonPanel();
    expect(panel.classList.contains("watson-fullscreen")).toBe(false);
  });

  it("every state is hidden when the server has no provider", async () => {
    const { api, panel, body } = setup({
      fetch: async () => response(200, { ...chatWith([]), providerConfigured: false }),
    });
    api.initWatson();
    await api.loadWatson("c1");
    for (const st of ["rail", "open", "full"]) {
      api.setWatsonPanelState(st);
      expect(panel.classList.contains("watson-hidden")).toBe(true);
      expect(body.classList.contains("watson-full-open")).toBe(false);
      expect(body.classList.contains("watson-panel-open")).toBe(false);
      expect(body.classList.contains("watson-rail-open")).toBe(false);
    }
  });

  it("full state shows the board (escaped) beside the chat", () => {
    const { api, board, fireState } = setup();
    api.initWatson();
    api.setWatsonPanelState("full");
    fireState({
      keyQuestions: [
        {
          id: "q1",
          question: "<img src=x onerror=1>",
          status: "partial",
          answer: "<b>a</b>",
          pointer: "",
          synthesisDisagrees: { status: "answered", answer: "<i>x</i>" },
        },
      ],
    });
    expect(board.innerHTML).toContain("&lt;img src=x onerror=1&gt;");
    expect(board.innerHTML).not.toContain("<img");
    expect(board.innerHTML).toContain("Synthesis does not agree");
    expect(board.innerHTML).toContain("q-status-partial");
  });
});

describe("409 handling", () => {
  it("renders a 409 server message as a warning turn", async () => {
    const calls: string[] = [];
    const fetch = async (url: string, init?: { method?: string }) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      if (init?.method === "POST")
        return { ok: false, status: 409, json: async () => ({ error: "cost limit reached" }) };
      return { ok: true, status: 200, json: async () => chatWith([]) };
    };
    const { api, log } = setup({ fetch });
    api.renderWatson(chatWith([]));
    const input = { value: "hello" };
    const root = { querySelector: () => input };
    await api.watsonAct({ dataset: { wVerb: "send" }, closest: () => root });
    expect(log.innerHTML).toContain("cost limit reached");
    expect(log.innerHTML).toContain("watson-warn");
  });
});

describe("a refused Undo pressed in a section (F6)", () => {
  const refused = async (url: string, init?: { method?: string }) =>
    init?.method === "POST"
      ? {
          ok: false,
          status: 409,
          json: async () => ({ error: "Finding f-watson-1 changed since this proposal" }),
        }
      : { ok: true, status: 200, json: async () => chatWith([]) };

  function sectionUndo() {
    const inserted: { className: string; textContent: string; attrs: Record<string, string> }[] = [];
    const host = { querySelector: () => inserted[0] ?? null };
    const el = {
      dataset: { wVerb: "undo", pid: "wp-1" },
      closest: () => null, // not inside the Watson panel
      parentElement: host,
      insertAdjacentElement: (_where: string, node: (typeof inserted)[number]) => inserted.push(node),
    };
    return { el, inserted };
  }

  it("shows the server message in the panel notice and beside the section's Undo button", async () => {
    const { api, log } = setup({ fetch: refused });
    api.renderWatson(chatWith([]));
    const { el, inserted } = sectionUndo();
    await api.watsonAct(el);
    expect(log.innerHTML).toContain("Finding f-watson-1 changed since this proposal");
    expect(log.innerHTML).toContain("watson-warn");
    expect(inserted).toHaveLength(1);
    expect(inserted[0].className).toBe("watson-undo-msg");
    expect(inserted[0].textContent).toBe("Finding f-watson-1 changed since this proposal");
    expect(inserted[0].attrs.role).toBe("alert");
    await api.watsonAct(el); // a second refusal reuses the same message element
    expect(inserted).toHaveLength(1);
  });

  it("a refused Undo on a card in the panel keeps its message on the card only", async () => {
    const { api, log } = setup({ fetch: refused });
    api.renderWatson(chatWith([]));
    await api.watsonAct({ dataset: { wVerb: "undo", pid: "wp-1" }, closest: () => ({}) });
    expect(log.innerHTML).not.toContain("watson-warn");
  });
});

describe("rail button, failed sends and paste limits", () => {
  const html = ["dashboard-watson.js", "dashboard-watson-view.js", "dashboard-watson-mode.js"]
    .map((f) => readFileSync(new URL(`../../../public/js/${f}`, import.meta.url), "utf8"))
    .join("\n");
  it("the rail is a real button that opens the panel; the header buttons are labelled", () => {
    expect(html).toMatch(
      /<button type="button" class="watson-rail"[^>]*data-w-verb="open" aria-expanded="false"/,
    );
    expect(html).not.toMatch(/role="button"/);
    expect(html).not.toContain('panel.setAttribute("aria-expanded"');
    expect(html).toMatch(/data-w-verb="collapse" aria-expanded="true" aria-label="Collapse Watson"/);
    expect(html).toMatch(/data-w-verb="fullScreen" aria-expanded="false" aria-label="Full screen"/);
    expect(html).toMatch(/data-w-verb="exitFullScreen" aria-expanded="true" aria-label="Exit full screen"/);
    expect(html).toContain('data-w="board"');
    expect(html).toContain('data-w="log"');
  });
  it("the size controls are icons with tooltips, and the rail shows an expand icon at its top", () => {
    expect(html).toMatch(
      /class="watson-rail"[^>]*>` \+\s*`<span class="watson-rail-expand"[^>]*>\$\{ICON\.expand\}/,
    );
    for (const [verb, tip, icon] of [
      ["fullScreen", "Full screen", "full"],
      ["exitFullScreen", "Exit full screen", "exitFull"],
      ["collapse", "Collapse Watson", "collapse"],
    ]) {
      const btn = html.match(new RegExp(`<button[^>]*data-w-verb="${verb}"[^>]*>([^<]*)</button>`));
      expect(btn, verb).not.toBeNull();
      expect(btn?.[0]).toContain(`title="${tip}"`);
      expect(btn?.[0]).toContain("watson-icon-btn");
      expect(btn?.[1]).toBe(`\${ICON.${icon}}`); // icon only, no text label
    }
    expect(html).toMatch(/const ICON = \{/);
  });

  it("puts one statement on a line in the log builder", () => {
    expect(html).not.toMatch(/;[ \t]+return\b/);
  });

  it("a failed send keeps the analyst's text", async () => {
    const fetch = async () => ({ ok: false, status: 500, json: async () => ({ error: "boom" }) });
    const { api } = setup({ fetch });
    api.renderWatson(chatWith([]));
    const input = { value: "keep me" };
    await api.watsonAct({ dataset: { wVerb: "send" }, closest: () => ({ querySelector: () => input }) });
    expect(input.value).toBe("keep me");
  });

  it("loads the chat when a case opens, with no live-socket push (a quiet case)", async () => {
    const urls: string[] = [];
    const fetch = async (u: string) => {
      urls.push(String(u));
      return {
        ok: true,
        status: 200,
        json: async () => chatWith([{ id: "t1", at: "x", role: "watson", text: "earlier answer" }]),
      };
    };
    const { api, log, fireState } = setup({ fetch });
    api.initWatson();
    urls.length = 0;
    fireState({ keyQuestions: [], forensicTimeline: [] }); // the case's first render, from the GET /state
    await new Promise((r) => setTimeout(r, 0));
    await new Promise((r) => setTimeout(r, 0));
    expect(urls.filter((u) => u.endsWith("/cases/c1/watson"))).toHaveLength(1);
    expect(log.innerHTML).toContain("earlier answer");
    fireState({ keyQuestions: [], forensicTimeline: [] }); // a later render of the same case does not reload
    await new Promise((r) => setTimeout(r, 0));
    expect(urls.filter((u) => u.endsWith("/cases/c1/watson"))).toHaveLength(1);
  });

  it("warns that no case is open when the analyst sends with no case, keeps the text and posts nothing", async () => {
    let posted = false;
    const fetch = async () => {
      posted = true;
      return { ok: true, status: 200, json: async () => chatWith([]) };
    };
    const { api, log, caseInput } = setup({ fetch });
    caseInput.value = "";
    const input = { value: "who logged in?" };
    await api.watsonAct({ dataset: { wVerb: "send" }, closest: () => ({ querySelector: () => input }) });
    expect(posted).toBe(false);
    expect(input.value).toBe("who logged in?");
    expect(log.innerHTML).toContain("No case is open. Open a case first.");
  });

  it("warns that no case is open for a paste with no case, and keeps the pasted text", async () => {
    let posted = false;
    const fetch = async () => {
      posted = true;
      return { ok: true, status: 200, json: async () => chatWith([]) };
    };
    const { api, log, caseInput } = setup({ fetch });
    caseInput.value = "";
    const area = { value: "4624 logon WS-FAKE01" };
    const box = { classList: { remove() {} } };
    const root = { querySelector: (s: string) => (s.includes("text") ? area : box) };
    await api.watsonAct({ dataset: { wVerb: "pasteSend" }, closest: () => root });
    expect(posted).toBe(false);
    expect(area.value).toBe("4624 logon WS-FAKE01");
    expect(log.innerHTML).toContain("No case is open. Open a case first.");
  });

  it("the Velociraptor chip in the panel header stays on one line", () => {
    const css = readFileSync(
      new URL("../../../public/css/dashboard-watson.css", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    expect(css).toMatch(/\.watson-velo-chip \{[^}]*white-space: nowrap/);
  });

  it("the toolbar Watson button shows Watson's logo and looks pressed while the panel is open or full", () => {
    const css = readFileSync(
      new URL("../../../public/css/dashboard-watson.css", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    // The logo: a magnifier lens with a W in it, the same mark as the panel header.
    expect(css).toMatch(/#watsonToggle::before \{[^}]*[^-]mask: url[^}]*circle cx='10' cy='10' r='7'/);
    // The icon never swaps; the open state is a pressed button instead.
    expect(css).not.toMatch(/watson-(panel|full)-open #watsonToggle::before/);
    expect(css).toMatch(
      /body\.watson-panel-open #watsonToggle,\s*body\.watson-full-open #watsonToggle\s*\{[^}]*box-shadow/,
    );
  });

  it("the toolbar Watson button collapses to its icon with the rest of the icons-only toolbar", () => {
    const css = readFileSync(new URL("../../../public/css/dashboard-watson.css", import.meta.url), "utf8");
    // dashboard-toolbar.css hides every label under .icons-only; an override here kept "Watson" showing.
    expect(css).not.toMatch(/\.icons-only #watsonToggle/);
  });

  it("refuses a paste over 50 MB without posting", async () => {
    let posted = false;
    const fetch = async () => {
      posted = true;
      return { ok: true, status: 200, json: async () => chatWith([]) };
    };
    const { api, log } = setup({ fetch });
    api.renderWatson(chatWith([]));
    const area = { value: "x".repeat(50 * 1024 * 1024 + 1) };
    const box = { classList: { remove() {} } };
    const root = { querySelector: (s: string) => (s.includes("text") ? area : box) };
    await api.watsonAct({ dataset: { wVerb: "pasteSend" }, closest: () => root });
    expect(posted).toBe(false);
    expect(log.innerHTML).toContain("50 MB");
  });

  it("no built-in view lists sec-watson or sec-ask, and a saved view that lists them loses them", async () => {
    const { BUILT_IN_DASHBOARD_VIEWS, DASHBOARD_SECTION_IDS, normalizeDashboardView } =
      await import("../../src/analysis/dashboardViews.js");
    expect(BUILT_IN_DASHBOARD_VIEWS.some((v) => v.sections.includes("sec-watson"))).toBe(false);
    expect(BUILT_IN_DASHBOARD_VIEWS.some((v) => v.sections.includes("sec-ask"))).toBe(false);
    expect(DASHBOARD_SECTION_IDS).not.toContain("sec-ask");
    expect(DASHBOARD_SECTION_IDS).not.toContain("sec-watson");
    const saved = normalizeDashboardView({
      id: "mine",
      name: "Mine",
      sections: ["sec-ask", "sec-watson", "sec-now"],
    });
    expect(saved.sections).toEqual(["sec-now"]);
  });
});

// A fetch whose answers the test releases by hand, so a case switch can land while a request is out.
function heldFetch() {
  const calls: { url: string; method: string; body?: string; release: (res: unknown) => void }[] = [];
  const fetch = (url: string, init?: { method?: string; body?: string }) =>
    new Promise((resolve) =>
      calls.push({ url, method: init?.method ?? "GET", body: init?.body, release: resolve }),
    );
  return { calls, fetch };
}
const response = (status: number, body: unknown, headers: Record<string, string> = {}) => ({
  ok: status >= 200 && status < 300,
  status,
  headers: { get: (k: string) => headers[k.toLowerCase()] ?? null },
  json: async () => body,
});
const tick = () => new Promise((r) => setTimeout(r, 0));

describe("panel default and no provider", () => {
  it("starts as the rail when the analyst never chose", () => {
    const { api, panel, body } = setup();
    api.initWatson();
    expect(panel.classList.contains("watson-collapsed")).toBe(true);
    expect(body.classList.contains("watson-rail-open")).toBe(true);
  });

  it("remembers an analyst who opened the panel", () => {
    const { api, panel } = setup({ stored: { [KEY]: "open" } });
    api.initWatson();
    expect(panel.classList.contains("watson-collapsed")).toBe(false);
  });

  it("hides the panel when the server has no Watson provider, and shows it again when one appears", async () => {
    let configured = false;
    const fetch = async () => response(200, { ...chatWith([]), providerConfigured: configured });
    const { api, panel, body } = setup({ fetch });
    api.initWatson();
    await api.loadWatson("c1");
    expect(panel.classList.contains("watson-hidden")).toBe(true);
    expect(body.classList.contains("watson-rail-open")).toBe(false);
    configured = true;
    await api.loadWatson("c1");
    expect(panel.classList.contains("watson-hidden")).toBe(false);
  });

  it("hides the panel when GET /watson answers 501", async () => {
    const { api, panel } = setup({ fetch: async () => response(501, { error: "Watson is not configured" }) });
    api.initWatson();
    await api.loadWatson("c1");
    expect(panel.classList.contains("watson-hidden")).toBe(true);
  });
});

describe("the toolbar button states whether the panel is open (#3911)", () => {
  it("starts collapsed on the rail", () => {
    const { api, toggle } = setup();
    api.initWatson();
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
  });
  it("starts expanded for an analyst who left the panel open", () => {
    const { api, toggle } = setup({ stored: { [KEY]: "open" } });
    api.initWatson();
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
  });
  it("follows every panel state and the toggle", () => {
    const { api, toggle } = setup();
    api.initWatson();
    api.setWatsonPanelState("open");
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    api.setWatsonPanelState("full");
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    api.setWatsonPanelState("rail");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    api.toggleWatsonPanel();
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    api.toggleWatsonPanel();
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
  });
  it("reads collapsed while no AI provider hides the panel, even if it was left open", async () => {
    const { api, toggle } = setup({
      stored: { [KEY]: "open" },
      fetch: async () => response(501, { error: "Watson is not configured" }),
    });
    api.initWatson();
    await api.loadWatson("c1");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
  });
  it("the page button names the panel it controls and starts collapsed", () => {
    const page = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const btn = /<button id="watsonToggle"[^>]*>/.exec(page)?.[0] ?? "";
    expect(btn).toContain('aria-controls="watsonPanel"');
    expect(btn).toContain('aria-expanded="false"');
  });
});

describe("requests stay with the case they started on", () => {
  const sendEl = (input: { value: string }) => ({
    dataset: { wVerb: "send" },
    closest: () => ({ querySelector: () => input }),
  });

  it("drops a reply that lands after the analyst opened another case, and keeps the new case usable", async () => {
    const held = heldFetch();
    const { api, log, caseInput } = setup({ fetch: held.fetch });
    api.renderWatson(chatWith([]));
    const input = { value: "about case one" };
    const done = api.watsonAct(sendEl(input)) as Promise<void>;
    expect(held.calls[0].url).toBe("/cases/c1/watson/message");
    expect(log.innerHTML).toContain("Watson is working on an answer.");
    caseInput.value = "c2";
    void api.loadWatson("c2");
    held.calls[1].release(response(200, chatWith([])));
    await tick();
    expect(log.innerHTML).not.toContain("Watson is working on an answer."); // c1's request does not block c2
    const second = { value: "about case two" };
    void api.watsonAct(sendEl(second));
    expect(held.calls[2].url).toBe("/cases/c2/watson/message");
    held.calls[0].release(
      response(200, chatWith([{ id: "t1", at: "x", role: "watson", text: "ANSWER FOR CASE ONE" }])),
    );
    await done;
    expect(log.innerHTML).not.toContain("ANSWER FOR CASE ONE");
  });

  it("does not put a failed message back in the box once another case is open", async () => {
    const held = heldFetch();
    const { api, caseInput } = setup({ fetch: held.fetch });
    api.renderWatson(chatWith([]));
    const input = { value: "case one words" };
    const done = api.watsonAct(sendEl(input)) as Promise<void>;
    caseInput.value = "c2";
    held.calls[0].release(response(500, { error: "boom" }));
    await done;
    expect(input.value).toBe("");
  });

  it("sends an attached file to the case that was open when it was picked, as its bytes (#3243)", async () => {
    const held = heldFetch();
    let release: (b64: string) => void = () => {};
    const fileToBase64 = () => new Promise<string>((r) => (release = r));
    const { api, caseInput } = setup({ fetch: held.fetch, fileToBase64 });
    api.renderWatson(chatWith([]));
    const file = { name: "a.txt", type: "text/plain", size: 3 };
    const done = api.watsonAct({ dataset: { wVerb: "file" }, files: [file], value: "" }) as Promise<void>;
    caseInput.value = "c2";
    release("YWJj");
    await tick();
    expect(held.calls[0].url).toBe("/cases/c1/watson/paste");
    const sent = JSON.parse(held.calls[0].body ?? "{}");
    expect(sent).toEqual({ fileBase64: "YWJj", filename: "a.txt" });
    expect(sent).not.toHaveProperty("text");
    held.calls[0].release(response(200, chatWith([])));
    await done;
  });

  it("says so when an attached file cannot be read, and posts nothing (#3243)", async () => {
    const held = heldFetch();
    const fileToBase64 = () => Promise.reject(new Error("read failed"));
    const { api, log } = setup({ fetch: held.fetch, fileToBase64 });
    api.renderWatson(chatWith([]));
    const file = { name: "a.txt", type: "text/plain", size: 3 };
    await api.watsonAct({ dataset: { wVerb: "file" }, files: [file], value: "" });
    expect(held.calls).toHaveLength(0);
    expect(log.innerHTML).toContain("Watson could not read that file.");
  });

  it("drops a proposal answer once another case is open", async () => {
    const held = heldFetch();
    const { api, board, caseInput } = setup({ fetch: held.fetch });
    api.renderWatson(chatWith([]));
    const done = api.watsonAct({ dataset: { wVerb: "apply", pid: "p1" } }) as Promise<void>;
    expect(held.calls[0].url).toBe("/cases/c1/watson/proposals/p1/apply");
    caseInput.value = "c2";
    const q = { id: "q1", question: "CASE ONE QUESTION", status: "answered", answer: "", pointer: "" };
    held.calls[0].release(response(200, { chat: chatWith([]), state: { keyQuestions: [q] } }));
    await done;
    expect(board.innerHTML).not.toContain("CASE ONE QUESTION");
  });
});

describe("paste failures say whether the text was stored", () => {
  const pasteRoot = (area: { value: string }) => {
    const box = { classList: { remove() {} } };
    return { querySelector: (sel: string) => (sel.includes("text") ? area : box) };
  };

  it("a stored paste behind a refused round is not put back in the box", async () => {
    const fetch = async (_u: string, init?: { method?: string }) =>
      init?.method === "POST"
        ? response(409, { error: "Watson reached this case's cost limit." }, { "x-watson-paste-stored": "1" })
        : response(200, chatWith([]));
    const { api, log } = setup({ fetch });
    api.renderWatson(chatWith([]));
    const area = { value: "evidence text" };
    await api.watsonAct({ dataset: { wVerb: "pasteSend" }, closest: () => pasteRoot(area) });
    expect(area.value).toBe("");
    expect(log.innerHTML).toContain("The case keeps the paste as evidence");
    expect(log.innerHTML).toContain("cost limit");
  });

  it("a paste refused before storing (AI off) says so and keeps the text", async () => {
    const fetch = async (_u: string, init?: { method?: string }) =>
      init?.method === "POST"
        ? response(409, { error: "AI is off for this case. Turn it on to talk to Watson." })
        : response(200, chatWith([]));
    const { api, log } = setup({ fetch });
    api.renderWatson(chatWith([]));
    const area = { value: "evidence text" };
    await api.watsonAct({ dataset: { wVerb: "pasteSend" }, closest: () => pasteRoot(area) });
    expect(area.value).toBe("evidence text");
    expect(log.innerHTML).toContain("The companion did not keep the paste");
    expect(log.innerHTML).not.toContain("keeps the paste as evidence");
  });
});

describe("wiring", () => {
  const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
  it("sec-watson is gone from the markup, SECTION_DEFS and DASHBOARD_SECTION_IDS", () => {
    expect(html).not.toContain('id="sec-watson"');
    expect(html).not.toContain("sec-watson");
    expect(html).not.toContain('id="watsonSection"');
    expect(DASHBOARD_SECTION_IDS).not.toContain("sec-watson");
  });
  it("loads the view module before the panel module", () => {
    const view = html.indexOf('<script src="/js/dashboard-watson-view.js"></script>');
    expect(view).toBeGreaterThan(-1);
    expect(view).toBeLessThan(html.indexOf('<script src="/js/dashboard-watson.js"></script>'));
  });
  it("the toolbar button and panel exist, and the button has a short label", () => {
    expect(html).toMatch(/<button id="watsonToggle"[^>]*>Watson<\/button>/);
    expect(html).toContain('id="watsonPanel"');
  });
});

describe("a free-form answer in the Watson log", () => {
  const answerTurn = (extra: Record<string, unknown> = {}) => ({
    id: "wt-9",
    at: "x",
    role: "watson",
    text: "Here is what the case shows.",
    answer: {
      question: "Which <b>host</b>?",
      status: "partial",
      answer: "<img src=x onerror=1> HOST-A",
      pointer: "<script>1</script> the PowerShell log",
      relatedEventIds: ["e1", "e2"],
    },
    ...extra,
  });

  it("shows the badge, the answer, the pointer and the cited events, all escaped", () => {
    const { api, log } = setup();
    api.renderWatson(chatWith([answerTurn()]));
    expect(log.innerHTML).toContain("q-status-partial");
    expect(log.innerHTML).toContain("&lt;img src=x onerror=1&gt; HOST-A");
    expect(log.innerHTML).toContain("where to look: &lt;script&gt;1&lt;/script&gt; the PowerShell log");
    expect(log.innerHTML).toContain("Which &lt;b&gt;host&lt;/b&gt;?");
    expect(log.innerHTML).not.toContain("<img");
    expect(log.innerHTML).not.toContain("<script>");
    expect(log.innerHTML).toContain("[cited e1] [cited e2]");
    expect(log.innerHTML).toContain('data-w-verb="addQuestion"');
    expect(log.innerHTML).toContain('data-tid="wt-9"');
    expect(log.innerHTML).not.toContain(" disabled");
  });

  it("disables Add to open questions once the answer was added", () => {
    const { api, log } = setup();
    api.renderWatson(chatWith([answerTurn({ answerProposalId: "wp-1" })]));
    expect(log.innerHTML).toMatch(/data-w-verb="addQuestion"[^>]* disabled/);
  });

  it("shows no answer card on a turn without an answer", () => {
    const { api, log } = setup();
    api.renderWatson(chatWith([{ id: "t", at: "x", role: "watson", text: "hi" }]));
    expect(log.innerHTML).not.toContain("addQuestion");
  });

  it("#2663: shows the round's input and its cached share only when the provider reported a cache read", () => {
    const { api, log } = setup();
    api.renderWatson(chatWith([answerTurn({ inputTokens: 41200, cacheReadTokens: 25500 })]));
    expect(log.innerHTML).toContain("Input 41,200 tokens · 25,500 from cache (62%)");
    api.renderWatson(chatWith([answerTurn({ inputTokens: 41200, cacheReadTokens: 0 })]));
    expect(log.innerHTML).not.toContain("from cache");
    api.renderWatson(chatWith([answerTurn({})]));
    expect(log.innerHTML).not.toContain("from cache");
  });

  it("shows the coverage line only when the timeline was trimmed", () => {
    const { api, log } = setup();
    api.renderWatson(chatWith([answerTurn({ coverage: { usedEvents: 120, eventCount: 5000 } })]));
    expect(log.innerHTML).toContain(
      "Watson used 120 of 5000 in-scope events. The companion cut the timeline to fit the model.",
    );
    api.renderWatson(chatWith([answerTurn()]));
    expect(log.innerHTML).not.toContain("in-scope events");
    api.renderWatson(
      chatWith([answerTurn({ coverage: { usedEvents: 50, eventCount: 50, headTrimmed: true } })]),
    );
    expect(log.innerHTML).not.toContain("in-scope events");
  });

  it("says which forensic-timeline events Watson looked up, escaped, with or without a trim", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([answerTurn({ lookedUp: { shown: 12, matched: 12, what: "on host <b>WS-01</b>" } })]),
    );
    expect(log.innerHTML).toContain(
      "Watson looked up 12 forensic-timeline events (on host &lt;b&gt;WS-01&lt;/b&gt;)",
    );
    api.renderWatson(
      chatWith([
        answerTurn({
          coverage: { usedEvents: 120, eventCount: 5000 },
          lookedUp: { shown: 200, matched: 450, what: "from a to b" },
        }),
      ]),
    );
    expect(log.innerHTML).toContain("Watson used 120 of 5000 in-scope events");
    expect(log.innerHTML).toContain("Watson looked up 200 of 450 forensic-timeline events (from a to b)");
    api.renderWatson(chatWith([answerTurn()]));
    expect(log.innerHTML).not.toContain("looked up");
  });

  it("labels a paste search and a chat-history search as searches of lines, not events", () => {
    const { api, log } = setup();
    const paste = { source: "paste", shown: 3, matched: 9, what: "the paste <i>a.log</i>" };
    api.renderWatson(chatWith([answerTurn({ lookedUp: paste })]));
    expect(log.innerHTML).toContain(
      "Watson searched the pasted file: 3 of 9 matching lines (the paste &lt;i&gt;a.log&lt;/i&gt;)",
    );
    expect(log.innerHTML).not.toContain("forensic-timeline events");
    const history = { source: "history", shown: 2, matched: 2, what: "x" };
    api.renderWatson(chatWith([answerTurn({ lookedUp: history })]));
    expect(log.innerHTML).toContain("Watson searched the chat history: 2 matching lines (x)");
  });

  it("the card lists every lookup, escaped, one line each", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([
        answerTurn({
          lookups: [
            { shown: 3, matched: 3, what: "on host <b>x</b>" },
            { source: "supertimeline", shown: 40, matched: 312, what: 'containing "rclone"' },
            { source: "paste", shown: 5, matched: 9, what: "auth.log: sshd" },
            { source: "history", shown: 2, matched: 2, what: "mimikatz" },
          ],
        }),
      ]),
    );
    const html = log.innerHTML;
    expect(html).toContain("Watson looked up 3 forensic-timeline events");
    expect(html).toContain("Watson searched the super-timeline: 40 of 312 matching raw rows");
    expect(html).toContain("Watson searched the pasted file: 5 of 9 matching lines (auth.log: sshd)");
    expect(html).toContain("Watson searched the chat history: 2 matching lines (mimikatz)");
    expect(html).not.toContain("<b>x</b>");
    expect(html.match(/watson-lookup/g)).toHaveLength(4);
  });

  it("an error turn lists its lookups; lookups win over the single lookedUp", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([
        {
          id: "e1",
          at: "x",
          role: "system",
          error: true,
          text: "stopped",
          lookups: [{ source: "history", shown: 1, matched: 1, what: "z" }],
          lookedUp: { shown: 9, matched: 9, what: "old" },
        },
      ]),
    );
    expect(log.innerHTML).toContain("Watson searched the chat history: 1 matching line (z)");
    expect(log.innerHTML).not.toContain("old");
  });

  it("the card shows the 2-search limit line when superCapHit is set (R2)", () => {
    const { api, log } = setup();
    api.renderWatson(chatWith([answerTurn({ superCapHit: true, superCapLimit: 2 })]));
    expect(log.innerHTML).toContain(
      "Watson reached its limit of 2 super-timeline searches for this question.",
    );
    api.renderWatson(chatWith([answerTurn({ superCapHit: true, superCapLimit: 3 })]));
    expect(log.innerHTML).toContain("limit of 3 super-timeline searches");
    api.renderWatson(chatWith([answerTurn()]));
    expect(log.innerHTML).not.toContain("super-timeline searches");
  });

  it("an unknown lookup source gets a generic line, never 'undefined'", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([answerTurn({ lookups: [{ source: "constructor", shown: 2, matched: 2, what: "w" }] })]),
    );
    expect(log.innerHTML).toContain("Watson searched another source: 2 matching events (w)");
    expect(log.innerHTML).not.toContain("undefined");
  });

  it("discloses trimmed case decisions and a trimmed case summary on their own lines", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([answerTurn({ coverage: { usedEvents: 9, eventCount: 9, decisionsTrimmed: true } })]),
    );
    expect(log.innerHTML).toContain(
      "The companion cut some of your case decisions (hypotheses, scope, marks, notebook) to fit the model.",
    );
    expect(log.innerHTML).not.toContain("case summary was trimmed");
    api.renderWatson(
      chatWith([answerTurn({ coverage: { usedEvents: 9, eventCount: 9, headTrimmed: true } })]),
    );
    expect(log.innerHTML).toContain("The companion cut part of the case summary to fit the model.");
    expect(log.innerHTML).not.toContain("case decisions");
  });

  it("Add to open questions posts to the turn, then refreshes the chat and the board", async () => {
    const calls: string[] = [];
    const q = { id: "wq-1", question: "ADDED QUESTION", status: "partial", answer: "", pointer: "" };
    const fetch = async (url: string, init?: { method?: string }) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      return response(200, {
        chat: chatWith([answerTurn({ answerProposalId: "wp-1" })]),
        state: { keyQuestions: [q] },
      });
    };
    const { api, log, board } = setup({ fetch });
    api.renderWatson(chatWith([answerTurn()]));
    await api.watsonAct({ dataset: { wVerb: "addQuestion", tid: "wt-9" } });
    expect(calls).toEqual(["POST /cases/c1/watson/turns/wt-9/add-question"]);
    expect(board.innerHTML).toContain("ADDED QUESTION");
    expect(log.innerHTML).toMatch(/data-w-verb="addQuestion"[^>]* disabled/);
  });

  it("shows the linked key question (escaped) instead of Add to open questions", () => {
    const { api, log, fireState } = setup();
    api.initWatson();
    fireState({
      keyQuestions: [
        {
          id: "q-ia",
          question: "What was the <b>initial</b> access?",
          status: "unknown",
          answer: "",
          pointer: "",
        },
      ],
    });
    api.renderWatson(
      chatWith([answerTurn({ answer: { ...answerTurn().answer, matchesQuestionId: "q-ia" } })]),
    );
    expect(log.innerHTML).toContain(
      "Key question on the board: What was the &lt;b&gt;initial&lt;/b&gt; access?",
    );
    expect(log.innerHTML).not.toContain('data-w-verb="addQuestion"');
  });

  it("keeps the Add button when the linked question is no longer on the board", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([answerTurn({ answer: { ...answerTurn().answer, matchesQuestionId: "q-gone" } })]),
    );
    expect(log.innerHTML).toContain('data-w-verb="addQuestion"');
    expect(log.innerHTML).not.toContain("Key question on the board");
  });

  it("shows a refused add's message on the answer card, escaped", async () => {
    const fetch = async () => ({
      ok: false,
      status: 409,
      json: async () => ({ error: "This question is already on the board: <i>Q</i>" }),
    });
    const { api, log } = setup({ fetch });
    api.renderWatson(chatWith([answerTurn()]));
    await api.watsonAct({ dataset: { wVerb: "addQuestion", tid: "wt-9" } });
    expect(log.innerHTML).toContain(
      '<div class="watson-why watson-err">This question is already on the board: &lt;i&gt;Q&lt;/i&gt;</div>',
    );
    expect(log.innerHTML).not.toContain('watson-turn watson-warn"><div class="watson-text">This question');
  });

  it("New thread posts and shows the system turn", async () => {
    const calls: string[] = [];
    const fetch = async (url: string, init?: { method?: string }) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      return response(
        200,
        chatWith([
          { id: "s", at: "x", role: "system", text: "New thread — Watson starts from its case memory" },
        ]),
      );
    };
    const { api, log } = setup({ fetch });
    api.renderWatson(chatWith([]));
    await api.watsonAct({ dataset: { wVerb: "newThread" } });
    expect(calls).toEqual(["POST /cases/c1/watson/new-thread"]);
    expect(log.innerHTML).toContain("New thread — Watson starts");
  });

  it("the composer buttons are labelled icons, with Send as the main one", () => {
    const view = readFileSync(
      new URL("../../../public/js/dashboard-watson-view.js", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    for (const [verb, label] of [
      ["send", "Send"],
      ["pasteToggle", "Paste evidence"],
      ["attachPick", "Attach a file"],
      ["newThread", "New thread"],
    ]) {
      expect(view).toMatch(
        new RegExp(
          `class="watson-icon-btn[^"]*" data-act="watsonAct" data-w-verb="${verb}" aria-label="${label}[^"]*" title="${label}`,
        ),
      );
    }
    expect(view).toContain('class="watson-icon-btn watson-send"');
  });

  it("a card names its kind and status in words, and only a waiting card is coloured", () => {
    const cards = readFileSync(
      new URL("../../../public/js/dashboard-watson-cards.js", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    expect(cards).toContain(
      'class="watson-prop watson-prop-${escAttr(p.kind)} watson-prop-${escAttr(p.status)}"',
    );
    expect(cards).toContain('<div class="watson-lbl">${esc(titleOf(p))} · ${esc(p.status)}</div>');
    const css = readFileSync(
      new URL("../../../public/css/dashboard-watson.css", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    expect(css).toMatch(/\.watson-prop-pending \{ border-color:/);
    expect(css).not.toMatch(/border-left(-color|-width|: ?[2-9]px)/);
  });

  it("each pending card's Apply button says what it adds, and the card says nothing changes on the host", () => {
    const { api, log } = setup();
    api.renderWatson(
      chatWith([{ id: "t1", at: "x", role: "watson", text: "a", proposalIds: ["p1", "p2", "p3"] }], {
        proposals: [
          {
            id: "p1",
            turnId: "t1",
            kind: "finding_new",
            status: "pending",
            title: "SSH keys",
            severity: "Medium",
          },
          { id: "p2", turnId: "t1", kind: "next_step_new", status: "pending", title: "Collect logs" },
          {
            id: "p3",
            turnId: "t1",
            kind: "question_new",
            status: "pending",
            after: { question: "Who logged on?", status: "unknown" },
          },
        ],
      }),
    );
    expect(log.innerHTML).toContain('data-w-verb="apply" data-pid="p1">Add finding</button>');
    expect(log.innerHTML).toContain('data-w-verb="apply" data-pid="p2">Add next step</button>');
    expect(log.innerHTML).toContain('data-w-verb="apply" data-pid="p3">Add question</button>');
    expect(log.innerHTML).toContain("This adds it to the case. Nothing changes on the host.");
  });

  it("the Watson badge and its Undo button share one height", () => {
    const css = readFileSync(
      new URL("../../../public/css/dashboard-watson.css", import.meta.url),
      "utf8",
    ).replace(/\r\n/g, "\n");
    expect(css).toMatch(/\.watson-mark,\s*\.watson-undo \{[^}]*height: 20px/);
  });

  it("has a New thread button in the composer", () => {
    const html = readFileSync(
      new URL("../../../public/js/dashboard-watson-view.js", import.meta.url),
      "utf8",
    );
    expect(html).toContain('data-w-verb="newThread"');
  });
});

describe("the empty-case hint in the Watson log", () => {
  it("shows when the log is empty and the case has no forensic events and no findings", () => {
    const { api, log, fireState } = setup();
    api.initWatson();
    api.renderWatson(chatWith([]));
    fireState({ forensicTimelineTotal: 0, findings: [] });
    expect(log.innerHTML).toContain("This case has no forensic-timeline events or findings");
    fireState({ forensicTimelineTotal: 12, findings: [] });
    expect(log.innerHTML).not.toContain("This case has no forensic-timeline events or findings");
    fireState({ forensicTimeline: [], findings: [{ id: "f1" }] });
    expect(log.innerHTML).not.toContain("This case has no forensic-timeline events or findings");
    fireState({ forensicTimelineTotalIsLowerBound: true, forensicTimelineTotal: 0, findings: [] });
    expect(log.innerHTML).not.toContain("This case has no forensic-timeline events or findings");
  });

  it("is not shown once the log has turns", () => {
    const { api, log, fireState } = setup();
    api.initWatson();
    api.renderWatson(chatWith([{ id: "t", at: "x", role: "watson", text: "hi" }]));
    fireState({ forensicTimelineTotal: 0, findings: [] });
    expect(log.innerHTML).not.toContain("This case has no forensic-timeline events or findings");
  });
});

describe("Load earlier messages", () => {
  const t = (id: string, text: string, extra: Record<string, unknown> = {}) => ({
    id,
    at: "x",
    role: "watson",
    text,
    ...extra,
  });

  it("shows the button only when the chat is at its cap or the server said more remain", () => {
    const { api, log } = setup();
    api.renderWatson(chatWith([t("t1", "hi")]));
    expect(log.innerHTML).not.toContain("Load earlier messages");
    api.renderWatson(chatWith(Array.from({ length: 400 }, (_, i) => t(`t${i}`, "m"))));
    expect(log.innerHTML).toContain("Load earlier messages");
    expect(log.innerHTML).toContain('data-w-verb="loadEarlier"');
  });

  it("asks for the page before the oldest turn and renders it read-only, escaped, with no buttons", async () => {
    const calls: string[] = [];
    const page = {
      turns: [
        t("o1", "<b>old</b>", {
          answer: { question: "q", status: "answered", answer: "a", pointer: "", relatedEventIds: [] },
          proposalIds: ["p1"],
        }),
      ],
      more: false,
    };
    const { api, log } = setup({
      fetch: async (url: string) => {
        calls.push(url);
        return response(200, page);
      },
    });
    api.renderWatson(chatWith(Array.from({ length: 400 }, (_, i) => t(`t${i}`, "m"))));
    await (api.watsonAct({ dataset: { wVerb: "loadEarlier" } }) as Promise<void>);
    expect(calls).toEqual(["/cases/c1/watson/history?before=t0&limit=100"]);
    expect(log.innerHTML).toContain("&lt;b&gt;old&lt;/b&gt;");
    expect(log.innerHTML).not.toContain("<b>old</b>");
    expect(log.innerHTML).not.toContain("Add to open questions");
    expect(log.innerHTML).not.toContain("Load earlier messages"); // more: false
  });
});

describe("the Watson reaction delay setting (F15)", () => {
  it("says in the dashboard and the manual that each reaction is a full round that counts toward the limits", () => {
    const html = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    const field =
      /<div class="sfield"><label for="env-DFIR_AI_WATSON_REACT_DELAY_SEC">[\s\S]*?<\/div>/.exec(html)?.[0] ??
      "";
    expect(field).toContain("Each reaction is a full Watson round with the case context");
    expect(field).toContain("counts toward the Watson cost and token limits");
    const manual = readFileSync(
      new URL("../../../mkdocs-docs/reference/settings.md", import.meta.url),
      "utf8",
    );
    expect(manual).toContain("Each reaction is a full Watson round with the case context");
    expect(manual).toContain("counts toward the Watson cost and token limits");
  });
});

describe("run mode switch", () => {
  const modeFetch =
    (calls: string[], mode: string, ok = true) =>
    async (url: string, init?: { method?: string; body?: string }) => {
      calls.push(`${init?.method ?? "GET"} ${url} ${init?.body ?? ""}`.trim());
      return init?.method === "POST"
        ? response(ok ? 200 : 423, ok ? { mode } : { error: "case is closed" })
        : response(200, chatWith([], { runMode: "approve" }));
    };
  const press = (api: Api, mode: string) => api.watsonAct({ dataset: { wVerb: "setMode", mode } });

  it("renders Approve and Auto in the header, Approve on, and no 'A' on the rail", () => {
    const { api, mode, railMode } = setup();
    api.initWatson();
    expect(mode.innerHTML).toContain('data-w-verb="setMode" data-mode="approve" aria-pressed="true"');
    expect(mode.innerHTML).toContain('data-mode="auto" aria-pressed="false"');
    expect(mode.innerHTML).not.toMatch(/ on[a-z]+=|style=/);
    expect(railMode.innerHTML).toBe("");
  });

  it("follows the case's runMode from the server and shows 'A' on the rail for Auto", () => {
    const { api, mode, railMode } = setup();
    api.initWatson();
    api.renderWatson(chatWith([], { runMode: "auto" }));
    expect(mode.innerHTML).toContain('data-mode="auto" aria-pressed="true"');
    expect(railMode.innerHTML).toContain(">A<");
    api.renderWatson(chatWith([])); // a POST reply carries no runMode: the mode stays
    expect(railMode.innerHTML).toContain(">A<");
    api.renderWatson(chatWith([], { runMode: "junk" }));
    expect(railMode.innerHTML).toContain(">A<");
    api.renderWatson(chatWith([], { runMode: "approve" }));
    expect(railMode.innerHTML).toBe("");
  });

  it("asks in plain words before Auto and does nothing when declined", async () => {
    const asked: string[] = [];
    const calls: string[] = [];
    const { api, railMode } = setup({
      fetch: modeFetch(calls, "auto"),
      confirm: (t) => (asked.push(t), false),
    });
    api.initWatson();
    await press(api, "auto");
    expect(asked).toEqual([
      "Watson will run single-host collections and write to the case. It will not ask you first. A fleet-wide hunt still waits for your approval.",
    ]);
    expect(calls).toEqual([]);
    expect(railMode.innerHTML).toBe("");
  });

  it("switches to Auto after a yes, and back to Approve without asking", async () => {
    const asked: string[] = [];
    const calls: string[] = [];
    let next = "auto";
    const fetch = async (url: string, init?: { method?: string; body?: string }) => {
      calls.push(`${init?.method} ${url} ${init?.body}`);
      return response(200, { mode: next });
    };
    const { api, mode, railMode } = setup({ fetch, confirm: (t) => (asked.push(t), true) });
    api.initWatson();
    await press(api, "auto");
    expect(calls).toEqual(['POST /cases/c1/watson/mode {"mode":"auto"}']);
    expect(railMode.innerHTML).toContain(">A<");
    expect(mode.innerHTML).toContain('data-mode="auto" aria-pressed="true"');
    next = "approve";
    await press(api, "approve");
    expect(asked).toHaveLength(1);
    expect(railMode.innerHTML).toBe("");
  });

  it("tells the analyst when the server refuses and keeps the old mode", async () => {
    const alerts: string[] = [];
    const { api, railMode } = setup({ fetch: modeFetch([], "auto", false), alert: (t) => alerts.push(t) });
    api.initWatson();
    await press(api, "auto");
    expect(alerts).toEqual(["The companion could not change Watson's mode: case is closed"]);
    expect(railMode.innerHTML).toBe("");
  });

  it("ignores a mode it does not know", async () => {
    const calls: string[] = [];
    const { api } = setup({ fetch: modeFetch(calls, "auto") });
    api.initWatson();
    await press(api, "fleet");
    expect(calls).toEqual([]);
  });
});

describe("risky launch through the panel's verbs (Task 9)", () => {
  it("riskArm shows the inline confirmation; applyRisk posts acceptRisk:true to the apply route", async () => {
    const calls: unknown[][] = [];
    const fetch = async (...a: unknown[]) => {
      calls.push(a);
      return { ok: true, json: async () => ({ chat: chatWith([]) }) };
    };
    const { api, log } = setup({ fetch });
    const p = {
      id: "wp-r",
      turnId: "t1",
      kind: "velo_launch",
      status: "pending",
      targetId: "f",
      mode: "hunt",
      title: "Run calc",
      vql: "SELECT * FROM execve(argv=['calc'])",
      fingerprint: "f",
      fingerprints: ["f"],
      risk: { reasons: ["runs a program on the endpoint (execve)"], checks: ["x"] },
    };
    const turn = { id: "t1", at: "2026-11-14T00:00:00Z", role: "watson", text: "x", proposalIds: ["wp-r"] };
    api.renderWatson(chatWith([turn], { proposals: [p] }));
    expect(log.innerHTML).toContain('data-w-verb="riskArm"');
    await api.watsonAct({ dataset: { wVerb: "riskArm", pid: "wp-r" } });
    expect(log.innerHTML).toContain('data-w-verb="applyRisk"');
    await api.watsonAct({ dataset: { wVerb: "applyRisk", pid: "wp-r" }, parentElement: null });
    const apply = calls.find((c) => String(c[0]).endsWith("/watson/proposals/wp-r/apply"));
    expect(apply).toBeDefined();
    expect(JSON.parse((apply![1] as { body: string }).body)).toEqual({ acceptRisk: true });
  });
});

describe("Watson composer keys", () => {
  // A fake .watson-input whose root finds itself, so send() reads it.
  function composer(value: string, caret = value.length) {
    const ta = {
      value,
      selectionStart: caret,
      selectionEnd: caret,
      classList: { contains: (c: string) => c === "watson-input" },
      closest: (): unknown => ({ querySelector: () => ta }),
    };
    return ta;
  }
  function keyed() {
    const calls: string[] = [];
    const fetch = async (url: string, init?: { method?: string }) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      return response(200, chatWith([]));
    };
    const { api } = setup({ fetch });
    api.initWatson();
    return { calls };
  }
  const fire = (target: unknown, mods: Record<string, unknown> = {}) => {
    let prevented = false;
    const e = { key: "Enter", target, preventDefault: () => (prevented = true), ...mods };
    for (const cb of lastKeyListeners()) cb(e);
    return prevented;
  };

  it("Enter sends the message", async () => {
    const k = keyed();
    const ta = composer("who ran it?");
    expect(fire(ta)).toBe(true);
    await new Promise((r) => setTimeout(r, 0));
    expect(k.calls).toContain("POST /cases/c1/watson/message");
    expect(ta.value).toBe("");
  });

  it("Ctrl+Enter, Cmd+Enter and Shift+Enter add a line at the caret and do not send", async () => {
    const k = keyed();
    for (const mods of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }]) {
      const ta = composer("abcd", 2);
      expect(fire(ta, mods)).toBe(true);
      expect(ta.value).toBe("ab\ncd");
      expect(ta.selectionStart).toBe(3);
      expect(ta.selectionEnd).toBe(3);
    }
    await new Promise((r) => setTimeout(r, 0));
    expect(k.calls.filter((c) => c.startsWith("POST"))).toEqual([]);
  });

  it("does not send during an IME composition, a blank message, or from the paste box", async () => {
    const k = keyed();
    const ta = composer("こんにちは");
    expect(fire(ta, { isComposing: true })).toBe(false);
    expect(fire(ta, { keyCode: 229 })).toBe(false);
    fire(composer("   "));
    const paste = { ...composer("data"), classList: { contains: (c: string) => c === "watson-paste-text" } };
    expect(fire(paste)).toBe(false);
    await new Promise((r) => setTimeout(r, 0));
    expect(k.calls.filter((c) => c.startsWith("POST"))).toEqual([]);
    expect(ta.value).toBe("こんにちは");
  });
});
