// A dialog button that sends something sends it once, and the dialog stays on screen until the
// outcome is in: no second press, no Escape, no backdrop click, no Cancel. The request is held by
// the test, so nothing here depends on timing.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface El {
  id: string;
  disabled: boolean;
  options: unknown[];
  attrs: Record<string, string>;
  classList: { contains(c: string): boolean };
  onclick?: () => unknown;
}
type Hold = (
  id: string,
  action: () => unknown,
  opts: { overlay: string; closers?: string[] },
) => () => Promise<unknown>;
type Listener = (e: object) => void;

function page() {
  const els = new Map<string, El>();
  const listeners: Record<string, Listener> = {};
  const el = (id: string): El => {
    let e = els.get(id);
    if (!e) {
      const attrs: Record<string, string> = {};
      e = Object.assign(
        {
          id,
          disabled: false,
          options: [] as unknown[],
          style: {},
          attrs,
          classList: { contains: () => true },
        },
        {
          setAttribute: (k: string, v: string) => void (attrs[k] = v),
          removeAttribute: (k: string) => void delete attrs[k],
          addEventListener: () => {},
        },
      );
      els.set(id, e);
    }
    return e;
  };
  const document = {
    getElementById: el,
    querySelectorAll: () => [],
    addEventListener: (type: string, fn: Listener) => void (listeners[type] = fn),
  };
  return { el, listeners, document };
}

function held() {
  const p = page();
  const { DfirBusy } = loadDashboardModule<{ DfirBusy: { hold: Hold } }>("dashboard-busy-button.js", [], {
    document: p.document,
  });
  let sent = 0;
  let answer: (fail?: boolean) => void = () => {};
  const action = () => {
    sent++;
    return new Promise((resolve, reject) => {
      answer = (fail) => (fail ? reject(new Error("refused")) : resolve(null));
    });
  };
  const press = DfirBusy.hold("go", action, { overlay: "dialog", closers: ["cancel"] });
  const blocked = (type: "keydown" | "click", e: object) => {
    let stopped = false;
    p.listeners[type]({ ...e, preventDefault: () => {}, stopImmediatePropagation: () => (stopped = true) });
    return stopped;
  };
  return { p, press, blocked, sent: () => sent, answer: (fail?: boolean) => answer(fail) };
}

describe("a held button", () => {
  it("sends once however often it is pressed", async () => {
    const h = held();
    const first = h.press();
    await h.press();
    await h.press();
    expect(h.sent()).toBe(1);
    h.answer();
    await first;
    void h.press();
    expect(h.sent()).toBe(2);
  });

  it("keeps the dialog up while the request is out", async () => {
    const h = held();
    const escape = () => h.blocked("keydown", { key: "Escape" });
    const backdrop = () => h.blocked("click", { target: h.p.el("dialog") });
    const first = h.press();
    expect([h.p.el("go").disabled, h.p.el("cancel").disabled]).toEqual([true, true]);
    expect(h.p.el("dialog").attrs["aria-busy"]).toBe("true");
    expect([escape(), backdrop()]).toEqual([true, true]);
    h.answer();
    await first;
    expect([h.p.el("go").disabled, h.p.el("cancel").disabled]).toEqual([false, false]);
    expect(h.p.el("dialog").attrs["aria-busy"]).toBeUndefined();
    expect([escape(), backdrop()]).toEqual([false, false]);
  });

  it("keeps Cancel held until the dialog's last request is answered", async () => {
    const p = page();
    const { DfirBusy } = loadDashboardModule<{ DfirBusy: { hold: Hold } }>("dashboard-busy-button.js", [], {
      document: p.document,
    });
    const answers: (() => void)[] = [];
    const send = () => new Promise<void>((resolve) => answers.push(resolve));
    const dialog = { overlay: "dialog", closers: ["cancel"] };
    const first = DfirBusy.hold("one", send, dialog)();
    const second = DfirBusy.hold("two", send, dialog)();
    answers[0]();
    await first;
    expect([p.el("one").disabled, p.el("two").disabled, p.el("cancel").disabled]).toEqual([
      false,
      true,
      true,
    ]);
    answers[1]();
    await second;
    expect([p.el("two").disabled, p.el("cancel").disabled]).toEqual([false, false]);
  });

  it("lets go after a failure, and leaves a button the dialog had disabled as it was", async () => {
    const h = held();
    h.p.el("cancel").disabled = true;
    const first = h.press();
    h.answer(true);
    await expect(first).rejects.toThrow("refused");
    expect([h.p.el("go").disabled, h.p.el("cancel").disabled]).toEqual([false, true]);
  });
});

const DIALOGS: [string, string, string[]][] = [
  ["dashboard-case-password.js", "initCasePassword", ["cpSave", "cpRemove"]],
  [
    "dashboard-server-sets.js",
    "initServerSets",
    ["sseSave", "sseTest", "sseTestIris", "sseTestTs", "sseTestVelo"],
  ],
  ["dashboard-ai-preview.js", "initAiPreview", ["aiPreviewRun"]],
  ["dashboard-save-template.js", "initSaveTemplate", ["stSave"]],
  ["dashboard-zip-archive.js", "initZipArchive", ["zaArchive"]],
  ["dashboard-settings-modal.js", "initSettingsModal", ["settingsSaveBtn"]],
  ["dashboard-setup-wizard.js", "initSetupWizard", ["wizSynthSaveBtn"]],
];

describe.each(DIALOGS)("%s", (file, init, buttons) => {
  it("wires its sending buttons through the hold", () => {
    const p = page();
    const wired: string[] = [];
    const api = loadDashboardModule<Record<string, () => void>>(file, ["dashboard-escape.js"], {
      document: p.document,
      localStorage: { getItem: () => null, setItem: () => {} },
      saveSettings: () => {}, // js/dashboard-env-settings.js
      wizEl: p.el, // js/dashboard-wizard-ai-step.js
      fetch: () => new Promise(() => {}),
      DfirBusy: {
        hold: (id: string) => {
          wired.push(id);
          return () => {};
        },
      },
    });
    api[init]();
    expect(wired).toEqual(expect.arrayContaining(buttons));
  });
});
