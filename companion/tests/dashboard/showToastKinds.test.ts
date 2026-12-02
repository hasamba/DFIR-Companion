import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { dashboardStylesheet, loadDashboardModule } from "../helpers/dashboardModule.js";

// #3228 — showToast styled every kind but "warn" as a confirmation, and hid it after 3.5 s. A
// failed save ("error") must look like a failure, stay long enough to read, and be dismissable.

interface FakeEl {
  id: string;
  className: string;
  textContent: string;
  offsetWidth: number;
  onclick: (() => void) | null;
  attrs: Record<string, string>;
  setAttribute: (k: string, v: string) => void;
  classList: { add: (c: string) => void; remove: (c: string) => void; contains: (c: string) => boolean };
}

function fakeEl(): FakeEl {
  const el: FakeEl = {
    id: "",
    className: "",
    textContent: "",
    offsetWidth: 0,
    onclick: null,
    attrs: {},
    setAttribute: (k, v) => {
      el.attrs[k] = v;
    },
    classList: {
      add: (c) => {
        if (!el.className.split(" ").includes(c)) el.className = (el.className + " " + c).trim();
      },
      remove: (c) => {
        el.className = el.className
          .split(" ")
          .filter((x) => x && x !== c)
          .join(" ");
      },
      contains: (c) => el.className.split(" ").includes(c),
    },
  };
  return el;
}

interface ToastApi {
  showToast: (text: string, kind?: string) => void;
}

let toastEl: FakeEl | null = null;
const statusEl = fakeEl();
const document = {
  getElementById: (id: string) => (id === "status" ? statusEl : id === "toast" ? toastEl : null),
  createElement: () => fakeEl(),
  body: {
    appendChild: (el: FakeEl) => {
      toastEl = el;
    },
  },
};

const api = loadDashboardModule<ToastApi>("dashboard-bulk-findings.js", [], {
  document,
  setTimeout: (fn: () => void, ms: number) => globalThis.setTimeout(fn, ms),
  clearTimeout: (t: ReturnType<typeof setTimeout>) => globalThis.clearTimeout(t),
});

const shown = () => !!toastEl && toastEl.classList.contains("show");

beforeEach(() => {
  vi.useFakeTimers();
  toastEl = null;
});
afterEach(() => {
  vi.useRealTimers();
});

describe("showToast kinds (#3228)", () => {
  it("an error toast gets the error class, an alert role, and stays for 10 s", () => {
    api.showToast("Finding status not saved: store broke", "error");
    expect(toastEl?.classList.contains("error")).toBe(true);
    expect(toastEl?.attrs.role).toBe("alert");
    expect(shown()).toBe(true);
    vi.advanceTimersByTime(9000);
    expect(shown()).toBe(true);
    vi.advanceTimersByTime(1000);
    expect(shown()).toBe(false);
  });

  it("clicking an error toast dismisses it before the timeout", () => {
    api.showToast("failed", "error");
    expect(typeof toastEl?.onclick).toBe("function");
    toastEl?.onclick?.();
    expect(shown()).toBe(false);
  });

  it("a warn toast keeps the 6 s amber behaviour", () => {
    api.showToast("refused", "warn");
    expect(toastEl?.classList.contains("warn")).toBe(true);
    vi.advanceTimersByTime(5900);
    expect(shown()).toBe(true);
    vi.advanceTimersByTime(100);
    expect(shown()).toBe(false);
  });

  it("a plain toast hides at 3.5 s with no click handler", () => {
    api.showToast("saved");
    expect(toastEl?.onclick).toBeNull();
    expect(toastEl?.attrs.role).toBe("status");
    vi.advanceTimersByTime(3400);
    expect(shown()).toBe(true);
    vi.advanceTimersByTime(100);
    expect(shown()).toBe(false);
  });

  it("an info toast after an error toast resets the class, timer and click handler", () => {
    api.showToast("failed", "error");
    vi.advanceTimersByTime(1000);
    api.showToast("saved");
    expect(toastEl?.classList.contains("error")).toBe(false);
    expect(toastEl?.onclick).toBeNull();
    vi.advanceTimersByTime(3500);
    expect(shown()).toBe(false);
  });

  it("the #status line still carries the text", () => {
    api.showToast("failed", "error");
    expect(statusEl.textContent).toBe("failed");
  });
});

describe("error toast stylesheet (#3228)", () => {
  const css = dashboardStylesheet();
  it("an error toast is red", () => {
    expect(css).toMatch(/\.toast\.error \{[^}]*border-color: var\(--sev-high\)/);
  });
  it("takes clicks only while shown, so a hidden one never blocks the page", () => {
    expect(css).toMatch(/\.toast\.error\.show \{[^}]*pointer-events: auto/);
    expect(css).not.toMatch(/\.toast\.error \{[^}]*pointer-events: auto/);
  });
});
