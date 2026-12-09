// #3447: the Now panel's "Story so far" labels a host that is out of scope — on a stage card and in the
// span strip — from the same server-resolved spellings as the Attack Path marks (#3436). The cards are
// built without AI, so this is where an AI-off case shows the host. All data synthetic.
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface OosApi {
  activeCaseId: string | null;
  setOutOfScopeHosts(caseId: string, body: unknown): void;
  outOfScopeLiveChange(caseId: string): void;
  paintNowStoryOos(): void;
}
interface StoryApi {
  cockpitStoryHtml(story: unknown): string;
}

class El {
  attrs: Record<string, string> = {};
  classes = new Set<string>();
  classList = {
    toggle: (c: string, on: boolean) => (on ? this.classes.add(c) : this.classes.delete(c)),
  };
  constructor(public textContent: string) {}
  setAttribute(n: string, v: string) {
    this.attrs[n] = v;
  }
  removeAttribute(n: string) {
    delete this.attrs[n];
  }
}

function ledger(spellings: string[]) {
  return {
    hosts: [{ name: "wks-oos-01.example", effectiveStatus: "out-of-scope" }],
    outOfScopeSpellings: spellings,
    outOfScopeShownForReview: 0,
  };
}

function load(hosts: El[]) {
  const calls: string[] = [];
  const body = { querySelectorAll: (sel: string) => (sel === ".now-host" ? hosts : []) };
  const api = loadDashboardModule<OosApi>("dashboard-oos-filter.js", [], {
    activeCaseId: "c1",
    document: { getElementById: (id: string) => (id === "cockpitBody" ? body : null) },
    localStorage: { getItem: () => null, setItem: () => {} },
    DfirState: { lastFt: () => [] },
    renderTimelineEvents: () => {},
    setTimeout: () => 0,
    clearTimeout: () => {},
    fetch: (url: string) => {
      calls.push(url);
      return new Promise(() => {});
    },
  });
  return { api, calls };
}

describe("Story so far: out-of-scope host labels (#3447)", () => {
  it("wraps the stage-card host and each strip host in a markable span, escaped", () => {
    const story = loadDashboardModule<StoryApi>("dashboard-cockpit-story.js", [
      "dashboard-escape.js",
      "dashboard-time.js",
    ]);
    const html = story.cockpitStoryHtml({
      synthesizedAt: null,
      shape: {
        firstAt: "2026-10-01T09:00:00Z",
        lastAt: "2026-10-01T10:00:00Z",
        hosts: ["WKS-01", "WKS-OOS-01.example"],
        hostsTotal: 2,
        accounts: ["svc-a"],
      },
      stages: [
        { tactic: "Privilege Escalation", eventCount: 3, firstAt: "2026-10-01T09:30:00Z", host: "<b>x" },
      ],
      missingStages: [],
    });
    expect(html).toContain('<b class="now-host">WKS-OOS-01.example</b>');
    expect(html).toContain('<span class="now-host">&lt;b&gt;x</span>');
    expect(html).not.toContain('<b class="now-host">svc-a</b>');
  });

  it("labels an out-of-scope host case-insensitively and leaves the others alone", () => {
    const oos = new El("WKS-OOS-01.Example");
    const other = new El("WKS-01");
    const { api } = load([oos, other]);
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example"]));
    api.paintNowStoryOos();
    expect(oos.classes.has("now-oos")).toBe(true);
    expect(oos.attrs.title).toMatch(/out of scope in Host Scope/);
    expect(other.classes.has("now-oos")).toBe(false);
  });

  it("asks for the ledger when the story names hosts and nothing is loaded yet", () => {
    const { api, calls } = load([new El("WKS-01")]);
    api.paintNowStoryOos();
    expect(calls).toEqual(["/cases/c1/host-scope"]);
  });

  it("asks for nothing when the story names no host", () => {
    const { api, calls } = load([]);
    api.paintNowStoryOos();
    expect(calls).toEqual([]);
  });

  it("drops the label when the decision no longer hides the host", () => {
    const oos = new El("wks-oos-01.example");
    const { api } = load([oos]);
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example"]));
    api.paintNowStoryOos();
    api.setOutOfScopeHosts("c1", ledger([]));
    expect(oos.classes.has("now-oos")).toBe(false);
    expect(oos.attrs.title).toBeUndefined();
  });

  it("drops the label on a live evidence change, until the refresh lands", () => {
    const oos = new El("wks-oos-01.example");
    const { api } = load([oos]);
    api.setOutOfScopeHosts("c1", ledger(["wks-oos-01.example"]));
    api.paintNowStoryOos();
    api.outOfScopeLiveChange("c1");
    expect(oos.classes.has("now-oos")).toBe(false);
  });
});
