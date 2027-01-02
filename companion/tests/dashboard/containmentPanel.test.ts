import { describe, it, expect } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface ContainmentApi {
  renderContainment(summary: unknown): string;
}

const panel = loadDashboardModule<ContainmentApi>("dashboard-containment.js", ["dashboard-escape.js"]);

const counts = (over: Record<string, unknown> = {}) => ({
  tracked: { hosts: 2, accounts: 0 },
  hosts: {
    "not-contained": 0,
    "network-isolated": 1,
    "persistence-removed": 0,
    reimaged: 0,
    "verified-clean": 1,
  },
  accounts: {
    "at-risk": 0,
    disabled: 0,
    "password-reset": 0,
    "sessions-revoked": 0,
    "mfa-reset": 0,
    "verified-clean": 0,
  },
  recurrences: 1,
  untracked: { hosts: 3, accounts: 0 },
  ...over,
});

const row = (over: Record<string, unknown> = {}) => ({
  kind: "host",
  name: "ws-042",
  state: "verified-clean",
  since: "2026-03-01T12:00:00.000Z",
  by: "alice",
  note: "",
  changeCount: 1,
  history: [],
  ...over,
});

describe("containment block", () => {
  // Found by /qa on 2026-12-29: "1 hosts with High/Critical activity not tracked".
  it("writes one tracked or untracked subject in the singular", () => {
    const html = panel.renderContainment({
      hosts: [row()],
      accounts: [],
      counts: counts({ tracked: { hosts: 1, accounts: 1 }, untracked: { hosts: 1, accounts: 1 } }),
      untracked: { hosts: ["ws-100"], accounts: ["alice"] },
    });
    expect(html).toContain("1 tracked host<");
    expect(html).toContain("1 host with High/Critical activity not tracked");
    expect(html).toContain("1 tracked account<");
    expect(html).toContain("1 account with High/Critical activity not tracked");
  });

  it("renders nothing without a summary", () => {
    expect(panel.renderContainment(null)).toBe("");
  });

  it("shows counts of tracked subjects, the untracked gap and the recurrence flag", () => {
    const html = panel.renderContainment({
      hosts: [
        row({
          recurrence: {
            since: "2026-03-01T12:00:00.000Z",
            events: 2,
            eventIds: [],
            byClass: {},
            timeUncertain: 0,
            possible: 0,
          },
        }),
      ],
      accounts: [],
      counts: counts(),
      untracked: { hosts: ["ws-100"], accounts: [] },
    });
    expect(html).toContain("2 tracked hosts");
    expect(html).toContain("1 of 2 network isolated");
    expect(html).toContain("3 hosts with High/Critical activity not tracked");
    expect(html).toContain("Recurrence: 2 High/Critical events");
    expect(html).toContain("Verified clean");
    expect(html).toContain("never isolates a host");
  });

  it("escapes subject names and proof references", () => {
    const html = panel.renderContainment({
      hosts: [
        row({ name: "<img src=x onerror=alert(1)>", proof: { kind: "note", ref: "<script>x</script>" } }),
      ],
      accounts: [],
      counts: counts(),
    });
    expect(html).not.toContain("<img src=x");
    expect(html).not.toContain("<script>x");
    expect(html).toContain("&lt;img");
  });
});

describe("a live update while the record form is being filled in", () => {
  const summary = (hosts: unknown[]) => ({ counts: counts(), hosts, accounts: [] });

  function painted() {
    const parts: Record<string, { innerHTML?: string; outerHTML?: string }> = {
      "[data-ct-recorded]": {},
      "#ctHostNames": {},
      "#ctAccountNames": {},
    };
    let whole = "";
    const writes = { whole: 0 };
    const body = {
      dataset: {} as Record<string, string>,
      addEventListener: () => {},
      querySelector: (selector: string) => (whole ? parts[selector] : null),
      get innerHTML() {
        return whole;
      },
      set innerHTML(html: string) {
        whole = html;
        writes.whole++;
      },
    };
    const { paintContainment } = loadDashboardModule<{
      paintContainment(caseId: string | null, next: unknown): void;
    }>("dashboard-containment.js", ["dashboard-escape.js"], {
      document: { getElementById: (id: string) => (id === "containmentBody" ? body : null) },
    });
    return { paint: paintContainment, parts, writes, body };
  }

  it("redraws what is recorded and leaves the form in place", () => {
    const { paint, parts, writes } = painted();
    paint("case-a", summary([row()]));
    paint("case-a", summary([row({ name: "ws-077" })]));
    expect(writes.whole).toBe(1);
    expect(parts["[data-ct-recorded]"].innerHTML).toContain("ws-077");
    expect(parts["[data-ct-recorded]"].innerHTML).not.toContain("data-ct-form");
  });

  it("draws a fresh form for another case, and clears the block when there is nothing to show", () => {
    const { paint, writes, body } = painted();
    paint("case-a", summary([row()]));
    paint("case-b", summary([row()]));
    expect(writes.whole).toBe(2);
    paint("case-b", null);
    expect(body.innerHTML).toBe("");
  });
});
