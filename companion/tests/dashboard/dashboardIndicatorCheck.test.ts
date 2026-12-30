// public/js/dashboard-indicator-check.js — the Hunt Workbench's indicator list card (#4385). The
// list comes from a third party and the rows from evidence, so nothing may become markup, and the
// three "no match" wordings must reach the analyst exactly as the server wrote them.
import { readFile } from "node:fs/promises";
import { describe, expect, it, vi } from "vitest";
import { STATIC_ASSETS } from "../../src/http/staticAssets.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface FakeEl {
  tagName: string;
  children: FakeEl[];
  textContent: string;
  listeners: Record<string, (() => void)[]>;
  appendChild(c: FakeEl): FakeEl;
  addEventListener(t: string, fn: () => void): void;
  setAttribute(): void;
  [key: string]: unknown;
}

function fakeEl(tag: string): FakeEl {
  let text = "";
  const el: FakeEl = {
    tagName: tag.toUpperCase(),
    children: [],
    listeners: {},
    value: "",
    get textContent(): string {
      return text + el.children.map((c) => c.textContent).join("");
    },
    set textContent(v: string) {
      text = String(v);
      el.children = [];
    },
    appendChild(c) {
      el.children.push(c);
      return c;
    },
    addEventListener(t, fn) {
      (el.listeners[t] ??= []).push(fn);
    },
    setAttribute() {},
  };
  return el;
}

const walk = (el: FakeEl): FakeEl[] => [el, ...el.children.flatMap(walk)];

const HOSTILE = '<img src=x onerror="alert(1)">';
const result = (over: Record<string, unknown>) => ({
  index: 0,
  value: "192.0.2.44",
  type: "ip",
  state: "not-found",
  text: "Not found in 3 rows (forensic 1, super-timeline only 2).",
  rows: 0,
  forensicRows: 0,
  superOnlyRows: 0,
  labRows: 0,
  subdomainRows: 0,
  occurrences: 0,
  listedRows: 0,
  hosts: [],
  common: [],
  ...over,
});

async function shown(run: Record<string, unknown>, results: unknown[], losses: string[] = []) {
  const box = fakeEl("div");
  const body = {
    run: { at: "2026-01-01T00:00:00Z", author: "alice", saved: true, ...run },
    results,
    losses,
    unread: [],
    unreadTotal: 0,
    list: "",
  };
  const api = loadDashboardModule<{ loadIndicatorCheck: (id: string) => void }>(
    "dashboard-indicator-check.js",
    [],
    {
      document: {
        getElementById: (id: string) => (id === "indicatorCheck" ? box : null),
        createElement: fakeEl,
      },
      fetch: async () => ({ ok: true, status: 200, json: async () => body }),
      setTimeout: () => 0,
      clearTimeout: () => undefined,
      confirm: vi.fn(),
    },
  );
  api.loadIndicatorCheck("c1");
  await new Promise((r) => setTimeout(r, 0));
  return { box, text: box.textContent };
}

describe("the indicator list card", () => {
  it("writes every value as text, never as markup", async () => {
    const source = await readFile(
      new URL("../../../public/js/dashboard-indicator-check.js", import.meta.url),
      "utf8",
    );
    expect(source).not.toMatch(/\.innerHTML\s*=|insertAdjacentHTML|outerHTML\s*=/);
    const { box, text } = await shown({ status: "done" }, [result({ value: HOSTILE, hosts: [HOSTILE] })]);
    expect(text).toContain(HOSTILE);
    expect(walk(box).map((e) => e.tagName)).not.toContain("IMG");
  });

  it("shows the clean 'Not found' wording with no warning", async () => {
    const { text } = await shown({ status: "done" }, [result({})]);
    expect(text).toContain("Not found in 3 rows (forensic 1, super-timeline only 2).");
    expect(text).not.toContain("Not every row");
    expect(text).not.toContain("Not fully checked");
  });

  it("warns that rows were lost, above the results", async () => {
    const { text } = await shown(
      { status: "done" },
      [result({})],
      ["imports cut 100 group(s) at the import row limit"],
    );
    expect(text).toContain("Not every row could be searched: imports cut 100 group(s)");
  });

  it("says a stopped check is not fully checked", async () => {
    const stopped = result({ state: "not-checked", text: "Not fully checked: the check was stopped." });
    const { text } = await shown({ status: "cancelled" }, [stopped]);
    expect(text).toContain("Not fully checked (cancelled).");
    expect(text).not.toContain("Not found");
  });

  it("sums up the results above the list, and never counts an unchecked value as not found", async () => {
    const { text } = await shown({ status: "cancelled" }, [
      result({ state: "found", rows: 1 }),
      result({ index: 1 }),
      result({ index: 2, state: "not-checked", text: "Not fully checked: the check was stopped." }),
    ]);
    expect(text).toContain("1 found, 1 not found, 1 not fully checked.");
  });

  it("is loaded, served, reloads with the case, and sits inside the Hunt Workbench", async () => {
    const read = (path: string) => readFile(new URL(`../../../public/${path}`, import.meta.url), "utf8");
    const html = await read("dashboard.html");
    expect(html).toContain('<script src="/js/dashboard-indicator-check.js"></script>');
    expect(STATIC_ASSETS["/js/dashboard-indicator-check.js"]).toMatch(/javascript/);
    const start = html.indexOf('<section id="sec-hunt-workbench"');
    expect(html.slice(start, html.indexOf("</section>", start))).toContain('id="indicatorCheck"');
    expect(await read("js/dashboard-case-connect.js")).toContain(
      '["indicatorCheck", () => loadIndicatorCheck(caseId)]',
    );
  });
});

const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));

const view = (id: string, results: unknown[]) => ({
  run: { id, status: "done", at: "2026-01-01T00:00:00Z", author: "alice", saved: true },
  results,
  losses: [],
  unread: [],
  unreadTotal: 0,
  list: "",
});

/** A card whose server answers can change between presses. */
async function card(results: unknown[]) {
  const box = fakeEl("div");
  const server = { view: view("run-a", results), posts: [] as { url: string; body: unknown }[] };
  const rows: ((body: unknown) => void)[] = [];
  const confirm = vi.fn((_question: string) => true);
  const reply = (body: unknown) => ({ ok: true, status: 200, json: async () => body });
  const api = loadDashboardModule<{ loadIndicatorCheck: (id: string) => void }>(
    "dashboard-indicator-check.js",
    [],
    {
      document: {
        getElementById: (id: string) => (id === "indicatorCheck" ? box : null),
        createElement: fakeEl,
      },
      fetch: async (url: string, init?: { body: string }) => {
        if (init) server.posts.push({ url, body: JSON.parse(init.body) });
        if (url.includes("/rows?"))
          return new Promise((resolve) => rows.push((body) => resolve(reply(body))));
        return reply(server.view);
      },
      setTimeout: () => 0,
      clearTimeout: () => undefined,
      confirm,
    },
  );
  const reload = async (): Promise<void> => {
    api.loadIndicatorCheck("c1");
    await tick();
  };
  await reload();
  const boxes = () => walk(box).filter((e) => e.type === "checkbox");
  const press = async (label: string): Promise<void> => {
    const found = walk(box).find((e) => e.tagName === "BUTTON" && e.textContent === label);
    found!.listeners.click[0]();
    await tick();
  };
  const check = (i: number): void => {
    boxes()[i].checked = true;
    boxes()[i].listeners.change[0]();
  };
  return { box, server, rows, confirm, reload, boxes, press, check };
}

describe("a result whose case is still being looked at", () => {
  it("shows the result at once, says so, and asks again", async () => {
    const box = fakeEl("div");
    const setTimeoutSpy = vi.fn(() => 0);
    const body = { ...view("run-a", [result({})]), verifying: true };
    const api = loadDashboardModule<{ loadIndicatorCheck: (id: string) => void }>(
      "dashboard-indicator-check.js",
      [],
      {
        document: {
          getElementById: (id: string) => (id === "indicatorCheck" ? box : null),
          createElement: fakeEl,
        },
        fetch: async () => ({ ok: true, status: 200, json: async () => body }),
        setTimeout: setTimeoutSpy,
        clearTimeout: () => undefined,
        confirm: vi.fn(),
      },
    );
    api.loadIndicatorCheck("c1");
    await tick();
    expect(box.textContent).toContain("192.0.2.44");
    expect(box.textContent).toContain("Checking whether the case changed since this check");
    expect(setTimeoutSpy).toHaveBeenCalled();
  });
});

describe("ticks belong to one run", () => {
  const many = Array.from({ length: 8 }, (_, i) => result({ index: i, value: `192.0.2.${i + 1}` }));

  it("lists the values in the confirmation and sends the run they were ticked in", async () => {
    const ui = await card(many);
    for (let i = 0; i < 7; i++) ui.check(i);
    await ui.press("Add ticked values to case IOCs");
    const question = ui.confirm.mock.calls[0][0];
    expect(question).toContain("192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5 and 2 more");
    expect(ui.server.posts[0].body).toEqual({ type: "ip", value: "192.0.2.1", indicatorRunId: "run-a" });
  });

  it("clears the ticks and open rows when another run replaces this one", async () => {
    const ui = await card([result({ listedRows: 1, rows: 1, state: "found" })]);
    ui.check(0);
    await ui.press("Show rows");
    ui.server.view = view("run-b", [result({ value: "198.51.100.9", listedRows: 1 })]);
    await ui.reload();
    expect(ui.boxes().map((b) => b.checked)).toEqual([false]);
    expect(ui.box.textContent).toContain("Show rows");
    await ui.press("Add ticked values to case IOCs");
    expect(ui.confirm).not.toHaveBeenCalled();
  });

  it("drops a row reply that belongs to an older run", async () => {
    const ui = await card([result({ listedRows: 1, rows: 1, state: "found" })]);
    await ui.press("Show rows");
    ui.rows[0]({
      runId: "run-old",
      total: 1,
      listed: 1,
      rows: [
        { id: "s1", where: "super", description: "OLD ROW", timestamp: "", asset: "", severity: "Info" },
      ],
    });
    await tick();
    expect(ui.box.textContent).not.toContain("OLD ROW");
  });
});
