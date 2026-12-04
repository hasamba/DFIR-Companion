import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3219 — faster finding triage: the assignee is picked from a list of the names already on the
// case (free text still allowed) instead of a browser prompt, and the findings bulk bar can set a
// status or an assignee on every selected finding. Every write — one finding or a bulk run — goes
// through one queue in the order the analyst acted, so a slow bulk run cannot overwrite a later
// single edit, and a case switch stops a run that has not finished.

interface BulkResult {
  done: number;
  failed: { id: string; why: string }[];
  skipped: number;
}
interface Api {
  loadFindingWorkflow(caseId: string): void;
  findingWorkflowControls(fid: string): string;
  setFindingWorkflowStatus(fid: string, value: string): void;
  assignFinding(fid: string, anchor?: unknown): void;
  knownFindingAssignees(): string[];
  findingWorkflowStatus(fid: string): string;
  findingWorkflowLoaded(): boolean;
  bulkSetFindingWorkflow(ids: readonly string[], patch: Record<string, string>): Promise<BulkResult>;
  bulkAssignFindings(ids: readonly string[], anchor?: unknown): void;
  findingAssigneePickerOpen(): boolean;
  prompt?: () => string | null;
}

// A small fake of the DOM vocabulary the picker uses — createElement, appendChild, attributes,
// listeners, focus. There is no DOM library in this repo; the picker is written to need only this.
interface FakeEl {
  tagName: string;
  id: string;
  className: string;
  type: string;
  value: string;
  textContent: string;
  hidden: boolean;
  style: Record<string, string>;
  children: FakeEl[];
  parent: FakeEl | null;
  attrs: Record<string, string>;
  listeners: Record<string, ((e: unknown) => void)[]>;
  setAttribute(k: string, v: string): void;
  getAttribute(k: string): string | null;
  appendChild(c: FakeEl): FakeEl;
  addEventListener(t: string, fn: (e: unknown) => void): void;
  removeEventListener(t: string, fn: (e: unknown) => void): void;
  remove(): void;
  contains(o: unknown): boolean;
  focus(): void;
  select(): void;
  getBoundingClientRect(): {
    top: number;
    left: number;
    bottom: number;
    right: number;
    width: number;
    height: number;
  };
  fire(t: string, e?: Record<string, unknown>): void;
}

function fakeEl(tag: string): FakeEl {
  const el: FakeEl = {
    tagName: tag.toUpperCase(),
    id: "",
    className: "",
    type: "",
    value: "",
    textContent: "",
    hidden: false,
    style: {},
    children: [],
    parent: null,
    attrs: {},
    listeners: {},
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
    },
    getAttribute(k) {
      return k in this.attrs ? this.attrs[k] : null;
    },
    appendChild(c) {
      c.parent = this;
      this.children.push(c);
      return c;
    },
    addEventListener(t, fn) {
      (this.listeners[t] ||= []).push(fn);
    },
    removeEventListener(t, fn) {
      this.listeners[t] = (this.listeners[t] || []).filter((f) => f !== fn);
    },
    remove() {
      if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this);
      this.parent = null;
    },
    contains(o) {
      let cur = o as FakeEl | null;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parent;
      }
      return false;
    },
    focus() {},
    select() {},
    getBoundingClientRect: () => ({ top: 10, left: 10, bottom: 30, right: 40, width: 30, height: 20 }),
    fire(t, e = {}) {
      const ev = { target: this, key: "", preventDefault() {}, stopPropagation() {}, ...e };
      for (const fn of this.listeners[t] || []) fn(ev);
    },
  };
  return el;
}
function walk(root: FakeEl, pred: (e: FakeEl) => boolean): FakeEl[] {
  const out: FakeEl[] = [];
  const go = (e: FakeEl) => {
    if (pred(e)) out.push(e);
    e.children.forEach(go);
  };
  go(root);
  return out;
}

interface Pending {
  url: string;
  body: Record<string, unknown>;
  resolve(body: unknown, init?: { ok?: boolean; status?: number }): void;
  reject(err: Error): void;
}

function harness(opts: { comments?: { author?: string }[][]; investigator?: string } = {}) {
  const pending: Pending[] = [];
  const renders: number[] = [];
  const toasts: { text: string; kind?: string }[] = [];
  let caseInput = "";
  let prompted = 0;
  const body = fakeEl("body");
  const caseEl = {
    get value() {
      return caseInput;
    },
  };
  const docListeners: Record<string, ((e: unknown) => void)[]> = {};
  const winListeners: Record<string, ((e: unknown) => void)[]> = {};
  const globals = {
    addEventListener: (t: string, fn: (e: unknown) => void) => (winListeners[t] ||= []).push(fn),
    removeEventListener: (t: string, fn: (e: unknown) => void) => {
      winListeners[t] = (winListeners[t] || []).filter((f) => f !== fn);
    },
    document: {
      body,
      getElementById: (id: string) => (id === "caseId" ? caseEl : walk(body, (e) => e.id === id)[0] || null),
      createElement: (tag: string) => fakeEl(tag),
      querySelector: () => null,
      addEventListener: (t: string, fn: (e: unknown) => void) => (docListeners[t] ||= []).push(fn),
      removeEventListener: (t: string, fn: (e: unknown) => void) => {
        docListeners[t] = (docListeners[t] || []).filter((f) => f !== fn);
      },
    },
    setTimeout,
    innerWidth: 1200,
    innerHeight: 800,
    fetch: (url: string, init?: { body?: string }) =>
      new Promise((res, rej) => {
        pending.push({
          url,
          body: init && init.body ? JSON.parse(init.body) : {},
          resolve: (b, i = {}) =>
            res({ ok: i.ok ?? true, status: i.status ?? 200, json: () => Promise.resolve(b) }),
          reject: rej,
        });
      }),
    DfirState: { lastState: () => ({ findings: [] }) },
    render: () => renders.push(1),
    investigatorName: () => opts.investigator ?? "",
    eachCommentList: (fn: (list: { author?: string }[]) => void) => (opts.comments || []).forEach(fn),
    showToast: (text: string, kind?: string) => toasts.push({ text, kind }),
    escAttr: (s: string) => String(s),
    esc: (s: string) => String(s),
    _workflowInitials: (s: string) => s.slice(0, 2),
    ICON_FLOW: "<svg/>",
    ICON_USER: "<svg/>",
  };
  const api = loadDashboardModule<Api>("dashboard-finding-workflow.js", [], globals);
  api.prompt = () => {
    prompted++;
    return null;
  };
  const picker = () => walk(body, (e) => e.id === "fwfAssignPop")[0];
  const pickerInput = () => walk(picker(), (e) => e.tagName === "INPUT")[0];
  const pickerButton = (label: string) =>
    walk(picker(), (e) => e.tagName === "BUTTON" && e.textContent === label)[0];
  const options = () => walk(picker(), (e) => e.tagName === "OPTION").map((o) => o.value);
  return {
    api,
    pending,
    renders,
    toasts,
    docListeners,
    winListeners,
    prompted: () => prompted,
    setCase: (id: string) => {
      caseInput = id;
    },
    picker,
    pickerInput,
    pickerButton,
    options,
  };
}

const rec = (fid: string, status: string | null, assignee = "", updatedBy = "") => ({
  findingId: fid,
  status,
  assignee,
  updatedBy,
});
const tick = () => new Promise((r) => setTimeout(r, 0));
const flush = async () => {
  for (let i = 0; i < 5; i++) await tick();
};

async function opened(h: ReturnType<typeof harness>, records: unknown[] = [], caseId = "A") {
  h.setCase(caseId);
  h.api.loadFindingWorkflow(caseId);
  h.pending.shift()!.resolve(records);
  await tick();
}

describe("assignee suggestions (#3219 part 1)", () => {
  it("lists the assignees, record authors, comment authors and the investigator once each, sorted", async () => {
    const h = harness({
      comments: [[{ author: "carol@example.test" }], [{ author: "Analyst-A@example.test" }, {}]],
      investigator: "dave@example.test",
    });
    await opened(h, [
      rec("f1", "new", "analyst-a@example.test", "bob@example.test"),
      rec("f2", null, "  analyst-a@example.test  "),
    ]);
    expect(h.api.knownFindingAssignees()).toEqual([
      "analyst-a@example.test",
      "bob@example.test",
      "carol@example.test",
      "dave@example.test",
    ]);
  });

  it("opens a picker with the suggestions instead of a browser prompt", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new", "analyst-a@example.test"), rec("f2", "new", "bob@example.test")]);
    h.api.assignFinding("f1");
    expect(h.prompted()).toBe(0);
    expect(h.api.findingAssigneePickerOpen()).toBe(true);
    expect(h.options()).toEqual(["analyst-a@example.test", "bob@example.test"]);
    expect(h.pickerInput().value).toBe("analyst-a@example.test");
    expect(h.pickerInput().getAttribute("maxlength")).toBe("120");
    const datalist = walk(h.picker(), (e) => e.tagName === "DATALIST")[0];
    expect(h.pickerInput().getAttribute("list")).toBe(datalist.id);
  });

  it("Save sends the typed name; a case-only variant of a known name reuses the known spelling", async () => {
    const h = harness();
    await opened(h, [rec("f2", "new", "Analyst-A@example.test")]);
    h.api.assignFinding("f1");
    h.pickerInput().value = "  analyst-a@EXAMPLE.test ";
    h.pickerButton("Save").fire("click");
    expect(h.api.findingAssigneePickerOpen()).toBe(false);
    expect(h.pending).toHaveLength(1);
    expect(h.pending[0].url).toBe("/cases/A/findings/f1/workflow");
    expect(h.pending[0].body.assignee).toBe("Analyst-A@example.test");
  });

  it("free text not on the list is still accepted", async () => {
    const h = harness();
    await opened(h);
    h.api.assignFinding("f1");
    h.pickerInput().value = "new-person@example.test";
    h.pickerInput().fire("keydown", { key: "Enter" });
    // Enter saves on the next tick, after a highlighted suggestion has filled the input.
    h.pickerInput().value = "new-person@example.test (picked)";
    await tick();
    expect(h.pending[0].body.assignee).toBe("new-person@example.test (picked)");
  });

  it("Unassign clears; Escape and Cancel send nothing", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new", "bob@example.test")]);
    h.api.assignFinding("f1");
    h.pickerInput().fire("keydown", { key: "Escape" });
    expect(h.api.findingAssigneePickerOpen()).toBe(false);
    h.api.assignFinding("f1");
    h.pickerButton("Cancel").fire("click");
    expect(h.pending).toHaveLength(0);
    h.api.assignFinding("f1");
    h.pickerButton("Unassign").fire("click");
    expect(h.pending[0].body.assignee).toBe("");
  });

  it("a picker opened in one case never writes after the analyst switched case", async () => {
    const h = harness();
    await opened(h);
    h.api.assignFinding("f1");
    h.pickerInput().value = "bob@example.test";
    h.setCase("B");
    h.pickerButton("Save").fire("click");
    expect(h.pending).toHaveLength(0);
    expect(h.api.findingAssigneePickerOpen()).toBe(false);
  });

  it("loading another case closes an open picker", async () => {
    const h = harness();
    await opened(h);
    h.api.assignFinding("f1");
    h.setCase("B");
    h.api.loadFindingWorkflow("B");
    expect(h.api.findingAssigneePickerOpen()).toBe(false);
  });
});

describe("bulk status and bulk assign (#3219 part 2)", () => {
  it("sends one workflow PATCH per selected finding, one at a time, then renders once", async () => {
    const h = harness();
    await opened(h);
    const run = h.api.bulkSetFindingWorkflow(["f1", "f2", "f3"], { status: "resolved" });
    expect(h.pending.map((p) => p.url)).toEqual(["/cases/A/findings/f1/workflow"]);
    const before = h.renders.length;
    for (const fid of ["f1", "f2", "f3"]) {
      await flush();
      const p = h.pending.shift()!;
      expect(p.url).toBe(`/cases/A/findings/${fid}/workflow`);
      expect(p.body.status).toBe("resolved");
      p.resolve({ record: rec(fid, "resolved") });
    }
    const result = await run;
    expect(result).toEqual({ done: 3, failed: [], skipped: 0 });
    expect(h.renders.length).toBe(before + 1);
    expect(h.api.findingWorkflowStatus("f2")).toBe("resolved");
    expect(h.toasts).toHaveLength(1);
    expect(h.toasts[0].kind).not.toBe("error");
    expect(h.toasts[0].text).toContain("3 findings");
  });

  it("reports each finding that failed and keeps the ones that saved", async () => {
    const h = harness();
    await opened(h, [rec("f2", "new")]);
    const run = h.api.bulkSetFindingWorkflow(["f1", "f2", "f3"], { status: "in_review" });
    await flush();
    h.pending.shift()!.resolve({ record: rec("f1", "in_review") });
    await flush();
    h.pending.shift()!.resolve({ error: "store broke" }, { ok: false, status: 500 });
    await flush();
    h.pending.shift()!.reject(new TypeError(""));
    const result = await run;
    expect(result.done).toBe(1);
    expect(result.failed.map((f) => f.id)).toEqual(["f2", "f3"]);
    expect(h.api.findingWorkflowStatus("f1")).toBe("in_review");
    expect(h.api.findingWorkflowStatus("f2")).toBe("new");
    const t = h.toasts.at(-1)!;
    expect(t.kind).toBe("error");
    expect(t.text).toContain("1 of 3");
    expect(t.text).toContain("f2 (store broke)");
    expect(t.text).toContain("f3 (network error)");
  });

  it("a null record is a successful clear; a missing record is a failure", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new"), rec("f2", "new")]);
    const run = h.api.bulkSetFindingWorkflow(["f1", "f2"], { status: "" });
    await flush();
    h.pending.shift()!.resolve({ record: null });
    await flush();
    h.pending.shift()!.resolve({});
    const result = await run;
    expect(result.done).toBe(1);
    expect(result.failed.map((f) => f.id)).toEqual(["f2"]);
    expect(h.api.findingWorkflowStatus("f1")).toBe("");
  });

  it("a case switch mid-run sends nothing more, paints nothing and says nothing", async () => {
    const h = harness();
    await opened(h);
    const run = h.api.bulkSetFindingWorkflow(["f1", "f2", "f3"], { status: "resolved" });
    await flush();
    const first = h.pending.shift()!;
    h.setCase("B");
    h.api.loadFindingWorkflow("B");
    h.pending.shift()!.resolve([]);
    await tick();
    const renders = h.renders.length;
    first.resolve({ record: rec("f1", "resolved") });
    const result = await run;
    await flush();
    expect(h.pending).toHaveLength(0);
    expect(result.skipped).toBe(2);
    expect(h.renders.length).toBe(renders);
    expect(h.toasts).toEqual([]);
  });

  it("a single edit made during a bulk run is sent after it, so the analyst's later choice wins", async () => {
    const h = harness();
    await opened(h);
    const run = h.api.bulkSetFindingWorkflow(["f1", "f2"], { status: "resolved" });
    h.api.setFindingWorkflowStatus("f2", "in_review");
    const order: string[] = [];
    for (let i = 0; i < 3; i++) {
      await flush();
      const p = h.pending.shift()!;
      order.push(`${p.url.split("/")[4]}=${String(p.body.status)}`);
      const fid = p.url.split("/")[4];
      p.resolve({ record: rec(fid, String(p.body.status)) });
    }
    await run;
    await flush();
    expect(order).toEqual(["f1=resolved", "f2=resolved", "f2=in_review"]);
    expect(h.api.findingWorkflowStatus("f2")).toBe("in_review");
  });

  it("bulk assign opens the picker; a blank Save is refused, Unassign clears everyone", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new", "bob@example.test")]);
    h.api.bulkAssignFindings(["f1", "f2"]);
    expect(h.pickerInput().value).toBe("");
    h.pickerButton("Save").fire("click");
    expect(h.pending).toHaveLength(0);
    expect(h.api.findingAssigneePickerOpen()).toBe(true);
    h.pickerButton("Unassign").fire("click");
    await flush();
    expect(h.pending[0].body.assignee).toBe("");
  });

  it("bulk assign with a name PATCHes every selected finding with that name", async () => {
    const h = harness();
    await opened(h);
    h.api.bulkAssignFindings(["f1", "f2"]);
    h.pickerInput().value = "analyst-a@example.test";
    h.pickerButton("Save").fire("click");
    await flush();
    const first = h.pending.shift()!;
    expect(first.body.assignee).toBe("analyst-a@example.test");
    first.resolve({ record: rec("f1", null, "analyst-a@example.test") });
    await flush();
    expect(h.pending.shift()!.url).toBe("/cases/A/findings/f2/workflow");
  });
});

describe("workflow loaded state (#3219 part 3 support)", () => {
  it("is false until this case's statuses have loaded, and after a switch", async () => {
    const h = harness();
    h.setCase("A");
    h.api.loadFindingWorkflow("A");
    expect(h.api.findingWorkflowLoaded()).toBe(false);
    h.pending.shift()!.resolve([rec("f1", null, "bob@example.test")]);
    await tick();
    expect(h.api.findingWorkflowLoaded()).toBe(true);
    expect(h.api.findingWorkflowStatus("f1")).toBe("");
    h.setCase("B");
    expect(h.api.findingWorkflowLoaded()).toBe(false);
  });
});

describe("picker save failures (#3229 still holds)", () => {
  it("a failed assignee save names the assignee field and the reason", async () => {
    const h = harness();
    await opened(h);
    h.api.assignFinding("f1");
    h.pickerInput().value = "bob@example.test";
    h.pickerButton("Save").fire("click");
    h.pending.shift()!.reject(new TypeError(""));
    await flush();
    expect(h.toasts).toHaveLength(1);
    expect(h.toasts[0].kind).toBe("error");
    expect(h.toasts[0].text).toContain("assignee");
    expect(h.toasts[0].text).toContain("network error");
  });
});

describe("code-review fixes (#3219)", () => {
  it("a bulk edit started before the first workflow load still runs to the end", async () => {
    const h = harness();
    h.setCase("A");
    const run = h.api.bulkSetFindingWorkflow(["f1", "f2"], { status: "resolved" });
    h.api.loadFindingWorkflow("A"); // the background loader starts while the first PATCH is out
    const patch1 = h.pending.find((p) => p.url.endsWith("/f1/workflow"))!;
    const get = h.pending.find((p) => p.url.endsWith("/finding-workflow"))!;
    h.pending.splice(0, h.pending.length);
    get.resolve([]);
    patch1.resolve({ record: rec("f1", "resolved") });
    await flush();
    h.pending.shift()!.resolve({ record: rec("f2", "resolved") });
    const result = await run;
    expect(result).toEqual({ done: 2, failed: [], skipped: 0 });
  });

  it("a refused workflow load keeps the known statuses and leaves the case unloaded", async () => {
    const h = harness();
    await opened(h, [rec("f1", "resolved")]);
    h.api.loadFindingWorkflow("A");
    h.pending.shift()!.resolve({ error: "boom" }, { ok: false, status: 500 });
    await flush();
    expect(h.api.findingWorkflowStatus("f1")).toBe("resolved");
    const fresh = harness();
    fresh.setCase("A");
    fresh.api.loadFindingWorkflow("A");
    fresh.pending.shift()!.resolve({ error: "boom" }, { ok: false, status: 500 });
    await flush();
    expect(fresh.api.findingWorkflowLoaded()).toBe(false);
  });

  it("a newer assignee edit does not hide a failed status save of the same finding", async () => {
    const h = harness();
    await opened(h, [rec("f1", "new")]);
    h.api.setFindingWorkflowStatus("f1", "resolved");
    const run = h.api.bulkSetFindingWorkflow(["f1"], { assignee: "bob@example.test" });
    h.pending.shift()!.resolve({ error: "store broke" }, { ok: false, status: 500 });
    await flush();
    h.pending.shift()!.resolve({ record: rec("f1", "new", "bob@example.test") });
    await run;
    expect(
      h.toasts.some((t) => t.kind === "error" && t.text.includes("status") && t.text.includes("store broke")),
    ).toBe(true);
  });
});

// #3295: the picker is placed once at a fixed screen position, so a scroll of the page or of any
// scrolling panel left it floating away from the finding it edits. It now closes, without saving,
// on an outside scroll or a window resize — the same as an outside click.
describe("assign picker closes on scroll and resize (#3295)", () => {
  const fireAll = (list: ((e: unknown) => void)[] | undefined, e: unknown) =>
    (list || []).slice().forEach((fn) => fn(e));

  it("a scroll anywhere outside the picker closes it and sends nothing", async () => {
    const h = harness();
    await opened(h);
    h.api.assignFinding("f1");
    h.pickerInput().value = "bob@example.test";
    fireAll(h.docListeners.scroll, { target: fakeEl("div") });
    expect(h.api.findingAssigneePickerOpen()).toBe(false);
    await flush();
    expect(h.pending).toHaveLength(0);
  });

  it("a scroll inside the picker keeps it open", async () => {
    const h = harness();
    await opened(h);
    h.api.assignFinding("f1");
    fireAll(h.docListeners.scroll, { target: h.pickerInput() });
    expect(h.api.findingAssigneePickerOpen()).toBe(true);
  });

  it("a window resize closes it and sends nothing", async () => {
    const h = harness();
    await opened(h);
    h.api.bulkAssignFindings(["f1", "f2"]);
    h.pickerInput().value = "bob@example.test";
    fireAll(h.winListeners.resize, {});
    expect(h.api.findingAssigneePickerOpen()).toBe(false);
    await flush();
    expect(h.pending).toHaveLength(0);
  });

  it("closing removes the scroll and resize listeners", async () => {
    const h = harness();
    await opened(h);
    h.api.assignFinding("f1");
    expect(h.docListeners.scroll).toHaveLength(1);
    expect(h.winListeners.resize).toHaveLength(1);
    h.pickerButton("Cancel").fire("click");
    expect(h.docListeners.scroll).toHaveLength(0);
    expect(h.winListeners.resize).toHaveLength(0);
  });
});
