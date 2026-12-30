// The column picker (#4389): the browser's reader matches the server's, the default layout draws
// nothing new, a value from evidence is escaped, and the choice survives a reload.
import { describe, expect, it } from "vitest";
import { createCanonicalEvent, upgradeForensicEvent } from "../../src/analysis/canonicalEvent.js";
import { readColumn, TIMELINE_COLUMNS } from "../../src/analysis/timelineColumns.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

interface Api {
  timelineCells: (surface: string, e: unknown, title: string) => string;
  timelineColumnSorted: (events: unknown[]) => { id: string }[] | null;
  timelineColumnValue: (e: unknown, id: string) => string;
  timelineForensicHead: () => string;
  timelineSortKey: (key: string) => string;
  timelineSuperHead: (data: unknown) => string;
  timelineSuperSortQuery: () => string;
}

const esc = (s: unknown): string => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;");

function load(stored: unknown, sort = { key: "date", dir: "asc" }): Api {
  const data = new Map([["dfir.timelineColumns", JSON.stringify(stored)]]);
  return loadDashboardModule<Api>("dashboard-columns.js", [], {
    URLSearchParams,
    esc,
    escAttr: (s: unknown) => esc(s).replace(/"/g, "&quot;"),
    timelineSort: sort,
    localStorage: {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (k: string, v: string) => void data.set(k, v),
    },
  });
}

const ev = (id: string, p: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-01-05T10:00:00Z",
  description: "d",
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...p,
});

const envelope = createCanonicalEvent({
  event: { category: "authentication", type: "signin", outcome: "success", action: "signin" },
  actor: { kind: "account", name: "bob@acme.example" },
  network: { source: { address: "192.0.2.10" }, destination: { port: 443 } },
  time: { observed: "2026-01-05T10:00:00Z", normalized: "2026-01-05T10:00:00Z" },
  evidence: { rawRecords: [{ source: "m365-signin", locator: "record:0" }] },
  producer: { importer: "m365", parserVersion: "1", mappingVersion: "m365-signin-v2" },
});

const FIXTURES = [
  ev("a", { canonical: envelope, asset: "ACME-DC01", sources: ["Entra ID"] }),
  ev("b", {
    srcIp: "198.51.100.7",
    port: 80,
    viewFields: { action: "deny", protocol: "TCP" },
    action: "write",
    processName: "cmd.exe",
  }),
  upgradeForensicEvent(
    ev("c", {
      description:
        "An account was successfully logged on (EventID 4624) - ACME\\alice, LogonType=3 IpAddress=203.0.113.9",
    }),
  ),
];

const choice = (ids: string[], extra = {}) => ({ forensic: { ids }, super: { ids, ...extra } });

describe("dashboard-columns (#4389)", () => {
  it("reads every column as the server does", () => {
    const api = load({});
    for (const e of FIXTURES)
      for (const { id } of TIMELINE_COLUMNS)
        expect([e.id, id, api.timelineColumnValue(e, id)]).toEqual([e.id, id, readColumn(e, id)]);
  });

  it("adds nothing in the default layout", () => {
    const api = load({}, { key: "destination.port", dir: "asc" });
    expect(api.timelineCells("forensic", FIXTURES[1], "title")).toBe("");
    expect(api.timelineForensicHead()).toBe("");
    expect(api.timelineSuperHead({})).toBe("");
    expect(api.timelineSuperSortQuery()).toBe("");
    expect(api.timelineColumnSorted(FIXTURES)).toBeNull();
  });

  it("draws the chosen cells in order, escaped, with blanks empty", () => {
    const api = load(choice(["source.ip", "action", "user", "description", "nonsense"]));
    const html = api.timelineCells("forensic", ev("x", { viewFields: { action: "<img src=x>" } }), "TITLE");
    expect(html).not.toContain("<img");
    expect(html).toContain('data-label="Action">&lt;img src=x></div>');
    expect(html).toContain('data-label="Source"></div>');
    expect(html).toContain('data-label="Description">TITLE</div>');
    expect(html).not.toContain("nonsense");
    expect(api.timelineCells("super", FIXTURES[1], "T")).toContain('data-label="Severity">Low</div>');
  });

  it("keeps the choice and its sort after a reload, and drops the sort with its column", () => {
    const sort = { column: "destination.port", dir: "desc" };
    const api = load(choice(["destination.port"], { sort }));
    expect(api.timelineSuperSortQuery()).toBe("&sort=destination.port&dir=desc");
    expect(api.timelineSuperHead({ sortRefused: true })).toContain("1,000,000 rows or fewer");
    expect(load(choice(["user"], { sort })).timelineSuperSortQuery()).toBe("");
  });

  it("sorts the loaded forensic rows by a column, blanks last", () => {
    const rows = [ev("n"), ev("hi", { port: 3389 }), ev("lo", { port: 80 })];
    const order = (dir: string): string =>
      load(choice(["destination.port"]), { key: "destination.port", dir })
        .timelineColumnSorted(rows)!
        .map((e) => e.id)
        .join(",");
    expect(order("asc")).toBe("lo,hi,n");
    expect(order("desc")).toBe("hi,lo,n");
    expect(load({}).timelineSortKey("severity")).toBe("severity");
    expect(load({}).timelineSortKey("payload")).toBe("date");
  });

  it("says a column sort covers the loaded rows only", () => {
    let text = "";
    const api = loadDashboardModule<{
      renderTimelineCount: (el: object, o: object) => void;
    }>("dashboard-timeline-display.js", [], {
      DfirState: { lastState: () => ({ forensicTimeline: [{}], forensicTimelineTotal: 5 }) },
      timelineColumnSorted: () => [],
    });
    api.renderTimelineCount(
      {
        set textContent(v: string) {
          text = v;
        },
      },
      { shown: 1, total: 1 },
    );
    expect(text).toContain("sorted the 1 loaded rows of 5");
  });
});
