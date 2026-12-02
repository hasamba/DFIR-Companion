import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3219 part 3 — keyboard triage on the findings list. Once the analyst clicks into the Findings
// section, j/k move between findings, 1-4 set a status, 0 clears it, a opens the assignee picker and
// u jumps to the next finding with no status. Clicking anywhere else gives the keys back to the
// Forensic Timeline, whose behaviour is unchanged. In the findings section f/i/p/n do nothing,
// so a key never acts on a timeline event the analyst can no longer see.

interface Api {
  initKeyboardNav(): void;
}

interface FakeCard {
  fid: string;
  shown: boolean;
  classes: Set<string>;
  scrolled: number;
  assignBtn: { fid: string };
}

function harness(opts: { loaded?: boolean; statuses?: Record<string, string> } = {}) {
  const handlers: Record<string, ((e: unknown) => void)[]> = {};
  const calls: string[] = [];
  const toasts: string[] = [];
  let caseId = "A";
  let pickerOpen = false;
  let helpOpen = false;
  let observerCb: (() => void) | null = null;
  let cards: FakeCard[] = [];
  const rows = ["e1", "e2"].map((id) => ({ id, classes: new Set<string>() }));
  const cardEl = (c: FakeCard) => ({
    getAttribute: (k: string) => (k === "data-fid" ? c.fid : null),
    getClientRects: () => (c.shown ? [1] : []),
    classList: {
      add: (n: string) => c.classes.add(n),
      remove: (n: string) => c.classes.delete(n),
      contains: (n: string) => c.classes.has(n),
    },
    scrollIntoView: () => c.scrolled++,
    querySelector: (sel: string) => (sel === ".fwf-assignee" ? c.assignBtn : null),
  });
  const rowEl = (r: (typeof rows)[number]) => ({
    getAttribute: (k: string) => (k === "data-evid" ? r.id : null),
    classList: {
      add: (n: string) => r.classes.add(n),
      remove: (n: string) => r.classes.delete(n),
      contains: (n: string) => r.classes.has(n),
    },
    scrollIntoView: () => {},
  });
  const SEC = { sec: true };
  const stub = () => ({
    addEventListener: () => {},
    classList: { contains: () => helpOpen, add() {}, remove() {} },
  });
  const document = {
    addEventListener: (t: string, fn: (e: unknown) => void) => (handlers[t] ||= []).push(fn),
    getElementById: (id: string) => {
      if (id === "caseId") return { value: caseId };
      if (id === "findings") return {};
      if (id === "sec-findings") return SEC;
      return stub();
    },
    querySelectorAll: (sel: string) => {
      if (sel === "#findings .finding[data-fid]") return cards.map(cardEl);
      if (sel === "#forensicTimeline .ev-row") return rows.map(rowEl);
      return [];
    },
    querySelector: (sel: string) => {
      const fid = sel.match(/^#findings \.finding\[data-fid="([^"]+)"\]$/)?.[1];
      if (fid) {
        const c = cards.find((x) => x.fid === fid);
        return c ? cardEl(c) : null;
      }
      if (sel === "#findings .finding.finding-kbd-focused") {
        const c = cards.find((x) => x.classes.has("finding-kbd-focused"));
        return c ? cardEl(c) : null;
      }
      const evid = sel.match(/data-evid="([^"]+)"/)?.[1];
      if (evid) {
        const r = rows.find((x) => x.id === evid);
        return r ? rowEl(r) : null;
      }
      if (sel === "#forensicTimeline .ev-row.ev-focused") {
        const r = rows.find((x) => x.classes.has("ev-focused"));
        return r ? rowEl(r) : null;
      }
      return null;
    },
  };
  const statuses = opts.statuses || {};
  const globals = {
    document,
    localStorage: { getItem: () => null, setItem() {} },
    CSS: { escape: (s: string) => s },
    MutationObserver: class {
      constructor(cb: () => void) {
        observerCb = cb;
      }
      observe() {}
    },
    DfirState: { lastFt: () => [{ id: "e1" }, { id: "e2" }] },
    toggleStar: (_c: string, id: string) => calls.push(`star:${id}`),
    togglePin: (id: string) => calls.push(`pin:${id}`),
    openCommentModal: (t: string, id: string) => calls.push(`note:${t}:${id}`),
    setFindingWorkflowStatus: (fid: string, v: string) => calls.push(`status:${fid}=${v}`),
    assignFinding: (fid: string, anchor: { fid?: string }) =>
      calls.push(`assign:${fid}:${anchor && anchor.fid}`),
    findingWorkflowStatus: (fid: string) => statuses[fid] || "",
    findingWorkflowLoaded: () => opts.loaded ?? true,
    findingAssigneePickerOpen: () => pickerOpen,
    showToast: (t: string) => toasts.push(t),
  };
  const api = loadDashboardModule<Api>("dashboard-keyboard-nav.js", [], globals);
  api.initKeyboardNav();

  const key = (k: string, target: Record<string, unknown> = { tagName: "BODY" }) => {
    let prevented = false;
    const ev = { key: k, target, preventDefault: () => (prevented = true) };
    (handlers.keydown || []).forEach((fn) => fn(ev));
    return prevented;
  };
  // A pointerdown on something inside (or outside) the findings section, optionally on one card.
  const clickIn = (where: "findings" | "timeline" | "picker", fid?: string) => {
    const target = {
      closest: (sel: string) => {
        if (sel === "#fwfAssignPop, #kbdHelpOverlay") return where === "picker" ? {} : null;
        if (sel === "#sec-findings") return where === "findings" ? {} : null;
        if (sel === "[data-fid]" || sel === "#findings .finding[data-fid]") {
          const c = fid ? cards.find((x) => x.fid === fid) : undefined;
          return c ? cardEl(c) : null;
        }
        return null;
      },
    };
    (handlers.pointerdown || []).forEach((fn) => fn({ type: "pointerdown", target }));
  };
  // The page moves focus to <main> after a click on a non-focusable spot: a focusin on a container.
  const focusContainer = () => {
    const target = { closest: () => null, contains: (o: unknown) => o === SEC };
    (handlers.focusin || []).forEach((fn) => fn({ type: "focusin", target }));
  };
  const setCards = (list: { fid: string; shown?: boolean }[]) => {
    cards = list.map((c) => ({
      fid: c.fid,
      shown: c.shown ?? true,
      classes: new Set<string>(),
      scrolled: 0,
      assignBtn: { fid: c.fid },
    }));
    observerCb?.(); // the findings list rendered
  };
  const focused = () => cards.find((c) => c.classes.has("finding-kbd-focused"))?.fid ?? null;
  return {
    key,
    clickIn,
    focusContainer,
    setCards,
    focused,
    calls,
    toasts,
    rows,
    rerender: () => {
      cards = cards.map((c) => ({ ...c, classes: new Set<string>() }));
      observerCb?.();
    },
    setCase: (id: string) => {
      caseId = id;
    },
    setPicker: (v: boolean) => {
      pickerOpen = v;
    },
    setHelp: (v: boolean) => {
      helpOpen = v;
    },
  };
}

describe("findings keyboard triage (#3219)", () => {
  it("timeline keys are unchanged until the analyst clicks into the findings section", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }, { fid: "F-2" }]);
    h.key("j");
    expect(h.rows[0].classes.has("ev-focused")).toBe(true);
    expect(h.focused()).toBeNull();
    h.key("f");
    expect(h.calls).toEqual(["star:e1"]);
  });

  it("j/k move between findings once the section has been clicked; clicking outside hands them back", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }, { fid: "F-2" }, { fid: "F-3" }]);
    h.clickIn("findings");
    expect(h.key("j")).toBe(true);
    expect(h.focused()).toBe("F-1");
    h.key("j");
    h.key("j");
    h.key("j");
    expect(h.focused()).toBe("F-3"); // clamps at the end
    h.key("k");
    expect(h.focused()).toBe("F-2");
    expect(h.rows.some((r) => r.classes.has("ev-focused"))).toBe(false);
    h.clickIn("timeline");
    h.key("j");
    expect(h.rows[0].classes.has("ev-focused")).toBe(true);
    expect(h.focused()).toBe("F-2");
  });

  it("a focusin on a container (the page focusing <main> after the click) keeps the findings scope", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }, { fid: "F-2" }]);
    h.clickIn("findings");
    h.focusContainer();
    h.key("j");
    expect(h.focused()).toBe("F-1");
    expect(h.rows.some((r) => r.classes.has("ev-focused"))).toBe(false);
  });

  it("clicking a finding card makes it the keyboard target; hidden cards are skipped", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }, { fid: "F-2", shown: false }, { fid: "F-3" }]);
    h.clickIn("findings", "F-1");
    expect(h.focused()).toBe("F-1");
    h.key("j");
    expect(h.focused()).toBe("F-3");
  });

  it("1-4 set the status of the focused finding and 0 clears it", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }]);
    h.clickIn("findings", "F-1");
    for (const k of ["1", "2", "3", "4", "0"]) h.key(k);
    expect(h.calls).toEqual([
      "status:F-1=new",
      "status:F-1=in_progress",
      "status:F-1=in_review",
      "status:F-1=resolved",
      "status:F-1=",
    ]);
  });

  it("keys still work while the finding's select checkbox has focus, but never while typing", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }]);
    h.clickIn("findings", "F-1");
    h.key("2", { tagName: "INPUT", type: "checkbox" });
    h.key("3", { tagName: "INPUT", type: "text" });
    h.key("4", { tagName: "SELECT" });
    expect(h.calls).toEqual(["status:F-1=in_progress"]);
  });

  it("a opens the assignee picker on the focused finding's assign button", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }, { fid: "F-2" }]);
    h.clickIn("findings", "F-2");
    h.key("a");
    expect(h.calls).toEqual(["assign:F-2:F-2"]);
  });

  it("status and assign keys do nothing with no target, a target filtered away, or after a case switch", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }]);
    h.clickIn("findings");
    h.key("1");
    h.clickIn("findings", "F-1");
    h.setCards([{ fid: "F-1", shown: false }]);
    h.key("2");
    h.setCards([{ fid: "F-1" }]);
    h.setCase("B");
    h.key("a");
    expect(h.calls).toEqual([]);
  });

  it("after a case switch, keys wait for the new case's cards instead of acting on the old ones", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }, { fid: "F-2" }]);
    h.clickIn("findings", "F-1");
    h.setCase("B"); // #caseId changed, the old case's cards are still on screen
    h.clickIn("findings", "F-2");
    h.key("j");
    h.key("1");
    h.key("u");
    expect(h.calls).toEqual([]);
    h.setCards([{ fid: "F-7" }]); // the new case's cards arrive
    h.key("j");
    h.key("1");
    expect(h.calls).toEqual(["status:F-7=new"]);
  });

  it("u jumps to the next finding with no status, wrapping round; an assignee alone is still untriaged", () => {
    const h = harness({ statuses: { "F-1": "new", "F-3": "resolved" } });
    h.setCards([{ fid: "F-1" }, { fid: "F-2" }, { fid: "F-3" }, { fid: "F-4" }]);
    h.clickIn("findings", "F-2");
    h.key("u");
    expect(h.focused()).toBe("F-4");
    h.key("u");
    expect(h.focused()).toBe("F-2");
  });

  it("u says so when every finding on screen has a status, and waits while statuses load", () => {
    const h = harness({ statuses: { "F-1": "new" } });
    h.setCards([{ fid: "F-1" }]);
    h.clickIn("findings");
    h.key("u");
    expect(h.focused()).toBeNull();
    expect(h.toasts.at(-1)).toMatch(/every finding/i);
    const loading = harness({ loaded: false });
    loading.setCards([{ fid: "F-1" }]);
    loading.clickIn("findings");
    loading.key("u");
    expect(loading.focused()).toBeNull();
    expect(loading.toasts.at(-1)).toMatch(/not loaded/i);
  });

  it("f, i, p and n do nothing in the findings section, so no hidden timeline event is touched", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }]);
    h.key("j"); // a timeline event is focused
    h.clickIn("findings", "F-1");
    for (const k of ["f", "i", "p", "n"]) h.key(k);
    expect(h.calls).toEqual([]);
  });

  it("no key acts while the assignee picker is open, and a click in the picker keeps the findings scope", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }]);
    h.clickIn("findings", "F-1");
    h.setPicker(true);
    h.clickIn("picker");
    h.key("1");
    expect(h.calls).toEqual([]);
    h.setPicker(false);
    h.key("1");
    expect(h.calls).toEqual(["status:F-1=new"]);
  });

  it("no shortcut but Esc and ? acts while the help overlay is open", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }]);
    h.clickIn("findings", "F-1");
    h.setHelp(true);
    h.key("1");
    h.key("j");
    expect(h.calls).toEqual([]);
    expect(h.focused()).toBe("F-1");
  });

  it("the focus ring comes back after the findings list re-renders; Esc clears it", () => {
    const h = harness();
    h.setCards([{ fid: "F-1" }, { fid: "F-2" }]);
    h.clickIn("findings", "F-2");
    h.rerender();
    expect(h.focused()).toBe("F-2");
    h.key("Escape");
    expect(h.focused()).toBeNull();
  });
});
