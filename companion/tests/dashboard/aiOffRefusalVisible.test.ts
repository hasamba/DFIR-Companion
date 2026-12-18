// Covers: #3813 — an AI-gated button refused because AI is off for the case must say so where the
// analyst is looking, and must not send them to restart a healthy server.
//
// - "⌖ hunt this" (adversary hints) used to clear its message line and write the refusal into the
//   fleet-hunt panel far down the page, with no scroll — the button's own panel showed nothing.
//   Every outcome now writes the message line and scrolls the fleet-hunt panel into view, as the
//   success path always did.
// - Gap hypothesise, Generate hypotheses and Review hypotheses appended "restart the companion
//   server if this 404s" to the server's own AI-off sentence. The advice is for a stale server's
//   bare 404, which carries no sentence, so it is kept only then.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// Mirrors companion/src/routes/aiOffRefusal.ts AI_OFF_TEXT.
const AI_OFF = "AI is off for this case — turn AI on to use this";
const RESTART = "restart the companion server";

interface El {
  value: string;
  textContent: string;
  innerHTML: string;
  disabled: boolean;
  onclick: (() => void) | null;
  style: Record<string, string>;
  scrolled: number;
  listeners: Record<string, (e: { stopPropagation: () => void }) => void>;
  addEventListener: (type: string, fn: (e: { stopPropagation: () => void }) => void) => void;
  scrollIntoView: () => void;
  querySelectorAll: () => unknown[];
}

interface Answer {
  status: number;
  /** The JSON body, or `undefined` for a body that is not JSON (a stale server's HTML 404). */
  body?: unknown;
}

/** A page where every POST is answered with `answer`; other reads answer an empty 200. */
function page(answer: Answer | "network") {
  const els = new Map<string, El>();
  const el = (id: string): El => {
    const have = els.get(id);
    if (have) return have;
    const made: El = {
      value: "",
      textContent: "",
      innerHTML: "",
      disabled: false,
      onclick: null,
      style: {},
      scrolled: 0,
      listeners: {},
      addEventListener(type, fn) {
        made.listeners[type] = fn;
      },
      scrollIntoView() {
        made.scrolled += 1;
      },
      querySelectorAll: () => [],
    };
    els.set(id, made);
    return made;
  };
  el("caseId").value = "case-1";
  const globals = {
    document: {
      getElementById: (id: string) => el(id),
      querySelector: () => null,
      querySelectorAll: (): unknown[] => [],
      addEventListener: () => {},
    },
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    fetch: (url: string, init?: { method?: string }) => {
      if (init?.method !== "POST" || url.endsWith("/presidio-pending"))
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ pending: [] }) });
      if (answer === "network") return Promise.reject(new TypeError("Failed to fetch"));
      return Promise.resolve({
        ok: answer.status < 400,
        status: answer.status,
        json: () =>
          answer.body === undefined
            ? Promise.reject(new SyntaxError("Unexpected token < in JSON"))
            : Promise.resolve(answer.body),
      });
    },
    investigatorName: () => "analyst",
    notebookEntry: () => null,
    render: () => {},
  };
  return { el, globals };
}

const settle = () => new Promise((r) => setTimeout(r, 10));
const AI_OFF_409: Answer = { status: 409, body: { error: AI_OFF, code: "ai_off" } };

describe("⌖ hunt this shows its outcome where the analyst is looking (#3813)", () => {
  async function hunt(answer: Answer | "network") {
    const p = page(answer);
    const api = loadDashboardModule<{ huntForTechnique: (id: string, btn: El | null) => void }>(
      "dashboard-adversary-hints.js",
      ["dashboard-escape.js", "dashboard-presidio.js"],
      p.globals,
    );
    const btn = p.el("huntBtn");
    api.huntForTechnique("T1059", btn);
    await settle();
    return { msg: p.el("suggestHuntsMsg"), panel: p.el("veloHuntSuggest"), sec: p.el("sec-velohunts"), btn };
  }

  it("AI off: the message line carries the server's sentence and the hunt panel is scrolled to", async () => {
    const { msg, panel, sec, btn } = await hunt(AI_OFF_409);
    expect(msg.textContent).toContain(AI_OFF);
    expect(panel.innerHTML).toContain(AI_OFF);
    expect(sec.scrolled).toBe(1);
    expect(btn.disabled).toBe(false);
    expect(btn.textContent).toBe("⌖ hunt this");
  });

  it("a network failure is shown on the message line and scrolled to as well", async () => {
    const { msg, sec } = await hunt("network");
    expect(msg.textContent).toContain("Failed to fetch");
    expect(sec.scrolled).toBe(1);
  });

  it("a Presidio hold reads as a hold on the message line, never as a failure", async () => {
    const { msg, sec } = await hunt({
      status: 409,
      body: { error: "presidio_approval_required", findings: [{ value: "HOST-A", category: "HOST" }] },
    });
    expect(msg.textContent).toContain("Technique hunt held for Presidio approval");
    expect(msg.textContent).not.toMatch(/error|failed|restart/i);
    expect(sec.scrolled).toBe(1);
  });

  it("a hostile sentence lands on the message line as text", async () => {
    const hostile = '<img src=x onerror="alert(1)">';
    const { msg, panel } = await hunt({ status: 409, body: { error: hostile } });
    expect(msg.textContent).toContain(hostile);
    expect(msg.innerHTML).toBe("");
    expect(panel.innerHTML).not.toContain("<img");
  });
});

describe("gap hypothesise keeps restart advice for a sentence-less answer only (#3813)", () => {
  async function hypothesise(answer: Answer) {
    const p = page(answer);
    const api = loadDashboardModule<{ doHypothesizeGaps: () => void }>(
      "dashboard-gap-hypotheses.js",
      ["dashboard-escape.js", "dashboard-presidio.js"],
      p.globals,
    );
    api.doHypothesizeGaps();
    await settle();
    return p.el("gapHypotheses").innerHTML;
  }

  it("AI off: the server's sentence, without restart advice", async () => {
    const html = await hypothesise(AI_OFF_409);
    expect(html).toContain(AI_OFF);
    expect(html).not.toContain(RESTART);
  });

  it("an error answer with no sentence still gets the restart advice", async () => {
    const html = await hypothesise({ status: 404, body: {} });
    expect(html).toContain(RESTART);
  });
});

describe.each([
  { name: "Generate hypotheses", btn: "hypGenerateBtn" },
  { name: "Review hypotheses", btn: "hypReviewBtn" },
])("$name shows the AI-off sentence without restart advice (#3813)", ({ btn }) => {
  async function press(answer: Answer) {
    const p = page(answer);
    const api = loadDashboardModule<{ initHypotheses: () => void }>(
      "dashboard-hypotheses.js",
      ["dashboard-escape.js", "dashboard-presidio.js"],
      p.globals,
    );
    api.initHypotheses();
    p.el(btn).listeners.click({ stopPropagation: () => {} });
    await settle();
    return p.el("hypGenMsg").textContent;
  }

  it("AI off (409 with a sentence): the sentence, no restart advice", async () => {
    const text = await press(AI_OFF_409);
    expect(text).toBe("failed: " + AI_OFF);
  });

  it("a stale server's 404 with no JSON body keeps the status and the restart advice", async () => {
    const text = await press({ status: 404 });
    expect(text).toBe(`failed: HTTP 404 — ${RESTART} if this 404s`);
  });
});
