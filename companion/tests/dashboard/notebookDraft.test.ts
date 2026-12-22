// #3225 — switching case (or cancelling a load) erased half-written notebook text with no warning.
// The text is now kept per case IN MEMORY while the page is open and put back when that case is
// opened again; the case switched to still never sees it (#2442). Reload/close asks first.
import { describe, expect, it, vi } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface NotebookApi {
  initNotebook(): void;
  loadNotebook(caseId: string): void;
  nbStartEdit(id: string): void;
}

interface Deferred {
  resolve: (v: unknown) => void;
  promise: Promise<unknown>;
}
function deferred(): Deferred {
  let resolve!: (v: unknown) => void;
  const promise = new Promise((res) => {
    resolve = res;
  });
  return { promise, resolve };
}
const settle = () => new Promise((r) => setTimeout(r, 0));

type Listener = (e: { preventDefault: () => void; returnValue?: unknown }) => void;

function page() {
  const focused: string[] = [];
  const els: Record<string, Record<string, unknown>> = {
    caseId: { value: "A" },
    nbList: { innerHTML: "" },
    nbText: { value: "", focus: () => focused.push("nbText") },
    nbType: { value: "note" },
    nbAddBtn: { textContent: "Add entry", onclick: null },
    nbMsg: { textContent: "" },
    nbAiToggle: { checked: false, addEventListener: () => undefined },
  };
  const calls: { url: string; method: string; d: Deferred }[] = [];
  const fetch = vi.fn((url: string, init?: { method?: string }) => {
    const d = deferred();
    calls.push({ url, method: init?.method || "GET", d });
    return d.promise;
  });
  const listeners = new Map<string, Listener>();
  let resetHandler: ((caseId: string | null) => void) | null = null;
  const mod = loadDashboardModule<NotebookApi>("dashboard-notebook.js", ["dashboard-escape.js"], {
    document: { getElementById: (id: string) => els[id] ?? null },
    fetch,
    investigatorName: () => "alice",
    addEventListener: (type: string, fn: Listener) => listeners.set(type, fn),
    DfirPanelDefer: {
      onReset: (fn: (caseId: string | null) => void) => {
        resetHandler = fn;
      },
    },
  });
  mod.initNotebook();
  const reply = (method: string, url: string, body: unknown, ok = true) => {
    const i = calls.findIndex((c) => c.method === method && c.url === url);
    const [c] = calls.splice(i, 1);
    c.d.resolve({ ok, status: ok ? 200 : 500, json: async () => body });
  };
  const open = async (caseId: string, list: unknown[]) => {
    els.caseId.value = caseId;
    mod.loadNotebook(caseId);
    reply("GET", `/cases/${caseId}/notebook`, list);
    await settle();
  };
  return {
    mod,
    els,
    calls,
    reply,
    open,
    listeners,
    focused,
    reset: (id: string | null) => resetHandler?.(id),
  };
}

const e1 = { id: "e1", type: "note", text: "case A note" };

describe("notebook draft kept per case (#3225)", () => {
  it("text typed in A survives A → B → A, and B never sees it", async () => {
    const p = page();
    await p.open("A", []);
    p.els.nbText.value = "draft A";
    p.els.nbType.value = "finding";
    p.els.caseId.value = "B";
    p.mod.loadNotebook("B");
    expect(p.els.nbText.value).toBe(""); // #2442 still holds
    p.reply("GET", "/cases/B/notebook", []);
    await settle();
    expect(p.els.nbText.value).toBe("");
    await p.open("A", []);
    expect(p.els.nbText.value).toBe("draft A");
    expect(p.els.nbType.value).toBe("finding");
    expect(String(p.els.nbMsg.textContent)).toMatch(/restored/i);
  });

  it("a changed edit comes back as the same edit when the entry still exists", async () => {
    const p = page();
    await p.open("A", [e1]);
    p.mod.nbStartEdit("e1");
    p.els.nbText.value = "case A note, revised";
    await p.open("B", []);
    await p.open("A", [e1]);
    expect(p.els.nbAddBtn.textContent).toBe("Save edit");
    expect(p.els.nbText.value).toBe("case A note, revised");
  });

  it("a changed edit whose entry is gone comes back as a new entry, and says so", async () => {
    const p = page();
    await p.open("A", [e1]);
    p.mod.nbStartEdit("e1");
    p.els.nbText.value = "case A note, revised";
    await p.open("B", []);
    await p.open("A", []);
    expect(p.els.nbAddBtn.textContent).toBe("Add entry");
    expect(p.els.nbText.value).toBe("case A note, revised");
    expect(String(p.els.nbMsg.textContent)).toMatch(/gone/i);
  });

  it("an unchanged edit (Edit pressed, nothing typed) is not kept", async () => {
    const p = page();
    await p.open("A", [e1]);
    p.mod.nbStartEdit("e1");
    await p.open("B", []);
    await p.open("A", [e1]);
    expect(p.els.nbText.value).toBe("");
    expect(p.els.nbAddBtn.textContent).toBe("Add entry");
  });

  it("text typed after reopening, before A answers, is not overwritten", async () => {
    const p = page();
    await p.open("A", []);
    p.els.nbText.value = "draft A";
    await p.open("B", []);
    p.els.caseId.value = "A";
    p.mod.loadNotebook("A");
    p.els.nbText.value = "typed meanwhile";
    p.reply("GET", "/cases/A/notebook", []);
    await settle();
    expect(p.els.nbText.value).toBe("typed meanwhile");
  });

  it("an add submitted in A that lands after the switch is not offered back as a draft", async () => {
    const p = page();
    await p.open("A", []);
    p.els.nbText.value = "draft A";
    (p.els.nbAddBtn.onclick as () => void)();
    p.els.caseId.value = "B";
    p.mod.loadNotebook("B"); // the text is still in the box at the switch, so it is stashed
    p.reply("POST", "/cases/A/notebook", { id: "e9" });
    await settle();
    p.reply("GET", "/cases/B/notebook", []);
    await settle();
    await p.open("A", [{ id: "e9", type: "note", text: "draft A" }]);
    expect(p.els.nbText.value).toBe("");
  });

  it("an add that lands after A was left and reopened clears the restored text (no double save)", async () => {
    const p = page();
    await p.open("A", []);
    p.els.nbText.value = "draft A";
    (p.els.nbAddBtn.onclick as () => void)();
    await p.open("B", []);
    await p.open("A", []); // the POST has not answered: the draft is put back
    expect(p.els.nbText.value).toBe("draft A");
    p.reply("POST", "/cases/A/notebook", { id: "e9" });
    await settle();
    expect(p.els.nbText.value).toBe("");
    expect(p.calls.some((c) => c.method === "GET" && c.url === "/cases/A/notebook")).toBe(true);
  });

  it("a cancelled load keeps the text too", async () => {
    const p = page();
    await p.open("A", []);
    p.els.nbText.value = "draft A";
    p.reset(null);
    expect(p.els.nbText.value).toBe("");
    await p.open("A", []);
    expect(p.els.nbText.value).toBe("draft A");
  });

  it("reload/close asks first only while there is unsaved text on screen", async () => {
    const p = page();
    await p.open("A", [e1]);
    const unload = p.listeners.get("beforeunload")!;
    expect(unload).toBeTypeOf("function");
    const quiet = { preventDefault: vi.fn() };
    unload(quiet);
    expect(quiet.preventDefault).not.toHaveBeenCalled();
    p.mod.nbStartEdit("e1"); // unchanged edit — nothing to lose
    unload(quiet);
    expect(quiet.preventDefault).not.toHaveBeenCalled();
    p.els.nbText.value = "unsaved";
    const loud: { preventDefault: ReturnType<typeof vi.fn<() => void>>; returnValue?: unknown } = {
      preventDefault: vi.fn(),
    };
    unload(loud);
    expect(loud.preventDefault).toHaveBeenCalled();
    expect(loud.returnValue).toBe("");
  });
});

// #3252: putting a kept edit back went through the Edit button's routine, which focuses the text
// box — so the notebook grabbed focus (and could scroll into view) while the analyst was elsewhere.
describe("restoring a kept edit does not steal focus (#3252)", () => {
  it("puts the edit back without focusing the text box", async () => {
    const p = page();
    await p.open("A", [e1]);
    p.mod.nbStartEdit("e1");
    p.els.nbText.value = "case A note, revised";
    await p.open("B", []);
    p.focused.length = 0;
    await p.open("A", [e1]);
    expect(p.els.nbText.value).toBe("case A note, revised");
    expect(p.els.nbAddBtn.textContent).toBe("Save edit");
    expect(p.focused).toEqual([]);
  });

  it("pressing Edit still focuses the text box", async () => {
    const p = page();
    await p.open("A", [e1]);
    p.mod.nbStartEdit("e1");
    expect(p.focused).toEqual(["nbText"]);
  });
});
