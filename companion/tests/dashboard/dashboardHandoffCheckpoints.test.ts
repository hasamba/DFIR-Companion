// #3239: the Handoff Brief panel — open work from other panels, publishing, and opening a published
// checkpoint exactly as it was with its "since this handoff" list.
import { readFileSync } from "node:fs";
import { createContext, runInContext } from "node:vm";
import { describe, expect, it } from "vitest";

const SRC = readFileSync(new URL("../../../public/js/dashboard-handoff.js", import.meta.url), "utf8");
const ESC = readFileSync(new URL("../../../public/js/dashboard-escape.js", import.meta.url), "utf8");
const LOAD_ERR = readFileSync(new URL("../../../public/js/dashboard-load-error.js", import.meta.url), "utf8");

const brief = (over: Record<string, unknown> = {}) => ({
  caseId: "c1",
  generatedAt: "2026-12-01T08:00:00.000Z",
  stateUpdatedAt: "2026-12-01T08:00:00.000Z",
  lastImport: null,
  findings: {
    bySeverity: { Critical: 0, High: 1, Medium: 0, Low: 0, Info: 0 },
    byStatus: { open: 1, confirmed: 0, dismissed: 0 },
    open: [],
    openTotal: 1,
    openNotShown: 0,
    inProgress: 0,
    unassigned: 1,
  },
  questions: [],
  questionsNotShown: 0,
  hypotheses: [],
  hypothesesNotShown: 0,
  threads: [],
  threadsNotShown: 0,
  nextSteps: [],
  nextStepsNotShown: 0,
  iocs: { total: 0, unenriched: 0 },
  handoffNotes: [],
  handoffNotesNotShown: 0,
  ...over,
});

function harness(routes: Record<string, () => unknown>) {
  const els: Record<string, Record<string, unknown>> = {};
  const body = { id: "body" };
  // A browser blurs an element when it is disabled, so focus falls to <body> (#3870).
  const doc: Record<string, unknown> = { activeElement: body, body };
  const makeEl = (id: string) => {
    let disabled = false;
    const node: Record<string, unknown> = { id, innerHTML: "", value: "", style: {}, textContent: "" };
    Object.defineProperty(node, "disabled", {
      enumerable: true,
      get: () => disabled,
      set: (v: boolean) => {
        disabled = v;
        if (v && doc.activeElement === node) doc.activeElement = body;
      },
    });
    node.focus = () => {
      if (!disabled) doc.activeElement = node;
    };
    return node;
  };
  const el = (id: string) => (els[id] ??= makeEl(id));
  doc.getElementById = el;
  doc.createElement = () => el("tmp");
  const posts: { url: string; body: unknown }[] = [];
  const ctx = createContext({
    window: {} as Record<string, unknown>,
    document: doc,
    confirm: () => true,
    crypto: { randomUUID: () => "req-1" },
    navigator: {},
    console,
    fetch: (url: string, init?: { method?: string; body?: string }) => {
      if (init?.method === "POST") posts.push({ url, body: JSON.parse(init.body || "{}") });
      const route = Object.keys(routes).find((k) => url.endsWith(k));
      const body = route ? routes[route]() : null;
      const ok = !!route && body !== null;
      return Promise.resolve({ ok, status: ok ? 200 : 404, json: () => Promise.resolve(body) });
    },
  });
  runInContext(
    `${ESC}\n${LOAD_ERR}\nthis.DfirLoadError = window.DfirLoadError;\n${SRC}\nthis.__w = window;`,
    ctx,
  );
  (ctx as unknown as { window: Record<string, unknown> }).window = (
    ctx as unknown as { __w: Record<string, unknown> }
  ).__w;
  const w = (ctx as unknown as { __w: Record<string, (...a: unknown[]) => void> }).__w;
  return { w, el, posts, doc, body };
}
const settle = () => new Promise((r) => setTimeout(r, 0));

describe("Handoff Brief panel (#3239)", () => {
  it("renders open collection requests and hunts not yet deployed, with counts beyond the list", async () => {
    const { w, el } = harness({
      "/cases/c1/handoff": () => ({
        brief: brief({
          openCollections: [{ summary: "collect Security.evtx from DC01", host: "DC01" }],
          openCollectionsNotShown: 3,
          huntsNotDeployed: [
            { title: "Autoruns on DC01", severity: "High", mode: "collection", targetHost: "DC01" },
          ],
          huntsNotDeployedNotShown: 0,
        }),
        markdown: "md",
      }),
      "/cases/c1/handoff/checkpoints": () => ({ checkpoints: [] }),
    });
    w.initHandoff();
    w.loadHandoff("c1");
    await settle();
    await settle();
    const html = String(el("handoffPanel").innerHTML);
    expect(html).toContain("Collection requests not yet satisfied");
    expect(html).toContain("collect Security.evtx from DC01");
    expect(html).toContain("and 3 more requests");
    expect(html).toContain("Suggested hunts not yet deployed");
    expect(html).toContain("on DC01");
  });

  it("opens a published checkpoint as it was: author, time, full note, and the since-handoff list", async () => {
    const id = "hc-20261201T080000000Z-abcdef";
    const { w, el } = harness({
      "/cases/c1/handoff": () => ({ brief: brief(), markdown: "live" }),
      "/cases/c1/handoff/checkpoints": () => ({
        checkpoints: [{ id, publishedAt: "2026-12-01T08:00:00.000Z", publishedBy: "alice", notePreview: "" }],
      }),
      [`/cases/c1/handoff/checkpoints/${id}`]: () => ({
        checkpoint: {
          id,
          publishedAt: "2026-12-01T08:00:00.000Z",
          publishedBy: "alice",
          note: "Check WS-03.\n<b>DC01</b>",
          brief: brief(),
          markdown: "frozen md",
        },
        sinceHandoff: {
          items: [
            {
              kind: "status-change",
              title: "Beacon on WS-01",
              detail: "confirmed → dismissed",
              reversal: true,
            },
          ],
          notShown: 0,
          total: 1,
        },
      }),
    });
    w.initHandoff();
    w.loadHandoff("c1");
    await settle();
    await settle();
    expect(String(el("handoffCheckpointSel").innerHTML)).toContain("Handoff 2026-12-01 08:00 UTC — alice");
    el("handoffCheckpointSel").value = id;
    (el("handoffCheckpointSel").onchange as () => void)();
    await settle();
    await settle();
    const html = String(el("handoffPanel").innerHTML);
    expect(html).toContain("Published handoff");
    expect(html).toContain("alice");
    expect(html).toContain("Check WS-03.\n&lt;b&gt;DC01&lt;/b&gt;");
    expect(html).toContain("Since this handoff (1)");
    expect(html).toContain("Status changed (reversal):");
  });

  it("Publish handoff posts the note with a request id", async () => {
    const { w, el, posts } = harness({
      "/cases/c1/handoff": () => ({ brief: brief(), markdown: "live" }),
      "/cases/c1/handoff/checkpoints": () => ({
        checkpoints: [],
        checkpoint: { id: "x" },
        created: true,
        noteSaved: true,
      }),
    });
    w.initHandoff();
    w.loadHandoff("c1");
    await settle();
    el("handoffText").value = "Check WS-03 first.";
    (el("handoffPublishBtn").onclick as () => void)();
    await settle();
    expect(posts).toEqual([
      {
        url: "/cases/c1/handoff/checkpoints",
        body: { note: "Check WS-03 first.", requestId: "req-1", author: "" },
      },
    ]);
  });
});

describe("Publish handoff in flight (#3239 review)", () => {
  it("a retry of the same draft after a failure reuses the request id", async () => {
    let fail = true;
    const { w, el, posts } = harness({
      "/cases/c1/handoff": () => ({ brief: brief(), markdown: "live" }),
      "/cases/c1/handoff/checkpoints": () =>
        fail ? null : { checkpoints: [], checkpoint: { id: "x" }, created: false },
    });
    w.initHandoff();
    w.loadHandoff("c1");
    await settle();
    el("handoffText").value = "note";
    fail = true;
    (el("handoffPublishBtn").onclick as () => void)();
    await settle();
    fail = false;
    (el("handoffPublishBtn").onclick as () => void)();
    await settle();
    const ids = posts.map((p) => (p.body as { requestId: string }).requestId);
    expect(ids).toHaveLength(2);
    expect(ids[0]).toBe(ids[1]);
  });
});

describe("Save / Publish handoff keep keyboard focus (#3870)", () => {
  const routes = (publishOk: boolean) => ({
    "/cases/c1/handoff": () => ({ brief: brief(), markdown: "live" }),
    "/cases/c1/handoff/checkpoints": () =>
      publishOk ? { checkpoints: [], checkpoint: { id: "x" }, created: true, noteSaved: true } : null,
    "/cases/c1/notebook": () => ({ ok: true }),
  });
  const click = (node: Record<string, unknown>) => (node.onclick as () => void)();

  it("Save handoff note returns focus to the button when the request finishes", async () => {
    const { w, el, doc } = harness(routes(true));
    w.initHandoff();
    w.loadHandoff("c1");
    await settle();
    el("handoffText").value = "Check WS-03 first.";
    (el("handoffSaveBtn").focus as () => void)();
    click(el("handoffSaveBtn"));
    await settle();
    await settle();
    expect(el("handoffSaveBtn").disabled).toBe(false);
    expect(doc.activeElement).toBe(el("handoffSaveBtn"));
  });

  it("Publish handoff returns focus to the button on success and on failure", async () => {
    for (const ok of [true, false]) {
      const { w, el, doc } = harness(routes(ok));
      w.initHandoff();
      w.loadHandoff("c1");
      await settle();
      el("handoffText").value = "note";
      (el("handoffPublishBtn").focus as () => void)();
      click(el("handoffPublishBtn"));
      await settle();
      await settle();
      expect(el("handoffPublishBtn").disabled).toBe(false);
      expect(doc.activeElement).toBe(el("handoffPublishBtn"));
    }
  });

  it("does not take focus when the button was not focused, or focus moved elsewhere meanwhile", async () => {
    const { w, el, doc, body } = harness(routes(true));
    w.initHandoff();
    w.loadHandoff("c1");
    await settle();
    el("handoffText").value = "note";
    click(el("handoffPublishBtn"));
    await settle();
    await settle();
    expect(doc.activeElement).toBe(body);

    el("handoffText").value = "another note";
    (el("handoffSaveBtn").focus as () => void)();
    click(el("handoffSaveBtn"));
    (el("handoffText").focus as () => void)();
    await settle();
    await settle();
    expect(doc.activeElement).toBe(el("handoffText"));
  });
});
