import { describe, expect, it, vi } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3233 — the false-positive cascade preview overlay: Apply resolves true once, Cancel resolves false,
// a late preview answer after Cancel changes nothing, and every listed string is escaped.

interface Affected {
  questions?: { id: string; question: string; outcome: string }[];
  nextSteps?: { id: string; action: string }[];
  hypotheses?: { id: string; title: string; outcome: string }[];
  alsoReview?: { id: string; title: string; findingId: string; basis: string }[];
}
interface PreviewApi {
  fpPreviewConfirm(caseId: string, body: unknown, intro: string): Promise<boolean>;
  fpPreviewRender(a: Affected): string;
  fpPreviewCancel(): void;
}

type Handler = (e?: unknown) => unknown;
function fakeElement(id: string) {
  const handlers: Record<string, Handler> = {};
  const classes = new Set<string>();
  return {
    id,
    handlers,
    disabled: false,
    value: id === "caseId" ? "c1" : "",
    textContent: "",
    innerHTML: "",
    classList: {
      add: (c: string) => classes.add(c),
      remove: (c: string) => classes.delete(c),
      has: (c: string) => classes.has(c),
    },
    addEventListener: (type: string, fn: Handler) => {
      handlers[type] = fn;
    },
  };
}

function harness(answer: () => Promise<unknown>) {
  const els: Record<string, ReturnType<typeof fakeElement>> = {};
  const el = (id: string) => (els[id] ??= fakeElement(id));
  const fetch = vi.fn(async () => ({ ok: true, status: 200, json: answer }));
  const api = loadDashboardModule<PreviewApi>("dashboard-fp-preview.js", ["dashboard-escape.js"], {
    document: { getElementById: el },
    fetch,
  });
  const flush = () => new Promise((r) => setTimeout(r, 0));
  const apply = () => {
    const b = el("fpPreviewApplyBtn");
    return b.handlers.click({ currentTarget: b });
  };
  return { api, el, fetch, flush, apply };
}

const affected: Affected = {
  questions: [{ id: "q1", question: "<img src=x>", outcome: "reopens" }],
  nextSteps: [],
  hypotheses: [],
  alsoReview: [{ id: "h1", title: "Lateral <b>", findingId: "f1", basis: "shared-event" }],
};

describe("false-positive cascade preview (#3233)", () => {
  it("posts the exact body to the preview route and resolves true on Apply, once", async () => {
    const h = harness(async () => ({ affected }));
    const body = { items: [{ kind: "ioc", ref: "10.0.0.5" }], reason: "duplicate", note: "" };
    const p = h.api.fpPreviewConfirm("c1", body, "intro");
    await h.flush();
    expect(h.fetch).toHaveBeenCalledWith(
      "/cases/c1/false-positive/preview",
      expect.objectContaining({ body: JSON.stringify(body) }),
    );
    expect(h.el("fpPreviewApplyBtn").disabled).toBe(false);
    h.apply();
    h.apply(); // a double click applies once
    expect(await p).toBe(true);
  });

  it("Cancel resolves false; a preview answering after Cancel enables nothing", async () => {
    let release!: (v: unknown) => void;
    const h = harness(() => new Promise((r) => (release = r)));
    const p = h.api.fpPreviewConfirm("c1", { items: [] }, "");
    await h.flush();
    h.el("fpPreviewCancelBtn").handlers.click();
    expect(await p).toBe(false);
    release({ affected });
    await h.flush();
    expect(h.el("fpPreviewApplyBtn").disabled).toBe(true);
    h.apply(); // nothing pending → nothing happens
  });

  it("a failed preview keeps Apply disabled and says nothing was saved", async () => {
    const h = harness(async () => ({}));
    h.fetch.mockImplementationOnce(async () => ({ ok: false, status: 500, json: async () => ({}) }));
    void h.api.fpPreviewConfirm("c1", { items: [] }, "");
    await h.flush();
    await h.flush();
    expect(h.el("fpPreviewApplyBtn").disabled).toBe(true);
    expect(h.el("fpPreviewBody").innerHTML).toContain("Nothing was saved");
  });

  it("escapes every listed string and keeps 'Also review' under its own heading", () => {
    const h = harness(async () => ({}));
    const html = h.api.fpPreviewRender(affected);
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<b>Lateral");
    expect(html).toContain("Also review — not changed automatically");
    expect(h.api.fpPreviewRender({})).toContain("No key question, next step or hypothesis changes.");
  });
});
