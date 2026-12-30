import { describe, expect, it, vi } from "vitest";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  HuntQueryCancelledError,
  HuntQueryLimitError,
  executeHuntQuery,
  type HuntEventPage,
  type HuntEventSource,
  type HuntSourceRequest,
} from "../../src/analysis/huntQueryExecutor.js";
import { parseHuntQuery } from "../../src/analysis/huntQueryParser.js";

function event(id: string, overrides: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-07-31T10:00:00.000Z",
    description: `event ${id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...overrides,
  };
}

function sourceFor(events: readonly ForensicEvent[]): {
  source: HuntEventSource;
  calls: HuntSourceRequest[];
} {
  const calls: HuntSourceRequest[] = [];
  return {
    calls,
    source: {
      readPage: vi.fn(async (request): Promise<HuntEventPage> => {
        calls.push(request);
        const start = request.cursor ?? 0;
        const selected = events.filter((item) => {
          if (request.plan.huntHost && item.asset !== request.plan.huntHost) return false;
          if (request.plan.huntSource) {
            const sources = [item.artifactName, ...(item.sources ?? [])];
            if (!sources.includes(request.plan.huntSource)) return false;
          }
          if (request.plan.severity && item.severity !== request.plan.severity) return false;
          if (request.plan.entityId && item.id !== request.plan.entityId) return false;
          if (request.plan.from && Date.parse(item.timestamp) < Date.parse(request.plan.from)) return false;
          if (request.plan.to && Date.parse(item.timestamp) > Date.parse(request.plan.to)) return false;
          return true;
        });
        const page = selected.slice(start, start + request.limit);
        return {
          events: page,
          nextCursor: start + page.length < selected.length ? start + page.length : null,
        };
      }),
    },
  };
}

describe("hunt query executor", () => {
  it("pushes eligible predicates into the indexed plan and cursor-pages matches", async () => {
    const { source, calls } = sourceFor([
      event("e1", { asset: "DC01", severity: "High" }),
      event("e2", { asset: "DC01", severity: "Low" }),
      event("e3", { asset: "WEB01", severity: "High" }),
    ]);
    const parsed = parseHuntQuery("host.name=DC01 AND severity=High AND description contains event");
    const first = await executeHuntQuery({
      caseId: "c1",
      dataset: "forensic",
      parsed,
      source,
      limit: 1,
    });

    expect(first.events.map((item) => item.id)).toEqual(["e1"]);
    expect(calls[0].plan).toMatchObject({ huntHost: "DC01", severity: "High" });
    expect(calls[0].limit).toBeLessThanOrEqual(500);
    expect(first.explanation).toContain("host index");
  });

  it("does not skip matches when a filtered page ends part-way through a source page", async () => {
    const rows = Array.from({ length: 40 }, (_, index) =>
      event(`e${index}`, {
        description: index % 2 === 0 ? "match" : "miss",
      }),
    );
    const { source } = sourceFor(rows);
    const parsed = parseHuntQuery("description=match");
    const ids: string[] = [];
    let cursor: string | undefined;

    do {
      const page = await executeHuntQuery({
        caseId: "c1",
        dataset: "forensic",
        parsed,
        source,
        cursor,
        limit: 3,
      });
      ids.push(...page.events.map((item) => item.id));
      cursor = page.nextCursor ?? undefined;
    } while (cursor);

    expect(ids).toEqual(rows.filter((_, index) => index % 2 === 0).map((item) => item.id));
  });

  // Export CSV could not tell a cut result from a complete one (#3220). `truncated` says that more
  // matches exist than this response carries, for paged and for sorted or grouped results.
  describe("truncated flag (#3220)", () => {
    const run = (query: string, rows: readonly ForensicEvent[], cursor?: string) =>
      executeHuntQuery({
        caseId: "c1",
        dataset: "forensic",
        parsed: parseHuntQuery(query),
        source: sourceFor(rows).source,
        limit: 2,
        cursor,
      });
    const rows = Array.from({ length: 5 }, (_, index) => event(`e${index}`, { asset: `WS-${index}` }));

    it("is true for a paged query with more pages and false on the last page", async () => {
      const first = await run("severity=Low", rows);
      expect(first.nextCursor).not.toBeNull();
      expect(first.truncated).toBe(true);
      let page = first;
      while (page.nextCursor) page = await run("severity=Low", rows, page.nextCursor);
      expect(page.truncated).toBe(false);
    });

    it("is false for a paged query that fits on one page", async () => {
      expect((await run("severity=Low", rows.slice(0, 2))).truncated).toBe(false);
    });

    it("is true for a sort over more matches than the limit, false when they fit", async () => {
      const sorted = await run("severity=Low | sort timestamp desc", rows);
      expect(sorted.events).toHaveLength(2);
      expect(sorted.matched).toBe(5);
      expect(sorted.truncated).toBe(true);
      expect((await run("severity=Low | sort timestamp desc", rows.slice(0, 2))).truncated).toBe(false);
    });

    it("is true for a group by with more groups than the limit, false when they fit", async () => {
      const grouped = await run("severity=Low | group by host.name | count", rows);
      expect(grouped.rows).toHaveLength(2);
      expect(grouped.truncated).toBe(true);
      expect((await run("severity=Low | group by host.name | count", rows.slice(0, 2))).truncated).toBe(
        false,
      );
    });
  });

  it("evaluates severity ordering and relative time windows deterministically", async () => {
    const { source } = sourceFor([
      event("old", { timestamp: "2026-07-31T07:59:59.000Z", severity: "Critical" }),
      event("low", { timestamp: "2026-07-31T09:00:00.000Z", severity: "Low" }),
      event("high", { timestamp: "2026-07-31T09:30:00.000Z", severity: "High" }),
    ]);
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "forensic",
      parsed: parseHuntQuery('severity>=High AND timestamp during "last 2h"'),
      source,
      now: new Date("2026-07-31T10:00:00.000Z"),
    });
    expect(result.events.map((item) => item.id)).toEqual(["high"]);
  });

  it("groups, counts and sorts without retaining an unbounded event array", async () => {
    const { source } = sourceFor([
      event("e1", { srcIp: "192.0.2.1" }),
      event("e2", { srcIp: "192.0.2.1" }),
      event("e3", { srcIp: "192.0.2.2" }),
    ]);
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "forensic",
      parsed: parseHuntQuery("source.ip exists | group by source.ip | count | sort count desc"),
      source,
    });
    expect(result.columns).toEqual(["source.ip", "count"]);
    expect(result.rows).toEqual([
      { "source.ip": "192.0.2.1", count: 2 },
      { "source.ip": "192.0.2.2", count: 1 },
    ]);
    expect(result.events).toEqual([]);
  });

  it("sums and averages only the numeric values of a mixed field (#2761)", async () => {
    const { source } = sourceFor([
      event("e1", { processName: "10" }),
      event("e2", { processName: "abc" }),
      event("e3", { processName: "20" }),
      event("e4", { processName: "  " }),
    ]);
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "forensic",
      parsed: parseHuntQuery("process.name exists | stats count(), sum(process.name), avg(process.name)"),
      source,
    });
    expect(result.rows).toEqual([{ count: 4, "sum_process.name": 30, "avg_process.name": 15 }]);
  });

  it("reports sum and avg over a field with no numeric values as not applicable (#2761)", async () => {
    const { source } = sourceFor([
      event("e1", { processName: "abc" }),
      event("e2", { processName: "def" }),
      event("e3", { processName: "" }),
    ]);
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "forensic",
      parsed: parseHuntQuery("process.name exists | stats sum(process.name), avg(process.name)"),
      source,
    });
    expect(result.rows).toEqual([{ "sum_process.name": null, "avg_process.name": null }]);
  });

  it("returns least-common values for a rare stage", async () => {
    const { source } = sourceFor([
      event("e1", { dstIp: "198.51.100.1" }),
      event("e2", { dstIp: "198.51.100.1" }),
      event("e3", { dstIp: "203.0.113.9" }),
    ]);
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "super",
      parsed: parseHuntQuery("destination.ip exists | rare destination.ip limit 1"),
      source,
    });
    expect(result.rows).toEqual([{ "destination.ip": "203.0.113.9", count: 1 }]);
  });

  it("counts DISTINCT HOSTS per value for a prevalence stage, rarest first (#2670)", async () => {
    const { source } = sourceFor([
      event("e1", { processName: "chrome.exe", asset: "WS-01" }),
      event("e2", { processName: "chrome.exe", asset: "WS-01.corp.test" }),
      event("e3", { processName: "chrome.exe", asset: "WS-02" }),
      event("e4", { processName: "chrome.exe", asset: "WS-03" }),
      event("e5", { processName: "rclone.exe", asset: "WS-02" }),
      event("e6", { processName: "rclone.exe", asset: "WS-02" }),
    ]);
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "super",
      parsed: parseHuntQuery("process.name exists | prevalence process.name"),
      source,
    });
    expect(result.columns).toEqual(["process.name", "hosts", "of_hosts", "events"]);
    expect(result.rows).toEqual([
      { "process.name": "rclone.exe", hosts: 1, of_hosts: 3, events: 2 },
      { "process.name": "chrome.exe", hosts: 3, of_hosts: 3, events: 4 },
    ]);
  });

  it("leaves the rare stage counting events, not hosts (#2670)", async () => {
    const { source } = sourceFor([
      event("e1", { processName: "a.exe", asset: "WS-01" }),
      event("e2", { processName: "a.exe", asset: "WS-01" }),
    ]);
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "super",
      parsed: parseHuntQuery("process.name exists | rare process.name"),
      source,
    });
    expect(result.rows).toEqual([{ "process.name": "a.exe", count: 2 }]);
  });

  it("requires all parameters before execution", async () => {
    const { source } = sourceFor([]);
    await expect(
      executeHuntQuery({
        caseId: "c1",
        dataset: "forensic",
        parsed: parseHuntQuery("host.name=$host"),
        source,
      }),
    ).rejects.toMatchObject({
      code: "missing_parameter",
    });
  });

  it("enforces the group limit", async () => {
    const { source } = sourceFor(
      Array.from({ length: 20 }, (_, index) => event(`e${index}`, { asset: `HOST-${index}` })),
    );
    await expect(
      executeHuntQuery({
        caseId: "c1",
        dataset: "forensic",
        parsed: parseHuntQuery("host.name exists | group by host.name | count"),
        source,
        limits: { maxGroups: 5 },
      }),
    ).rejects.toMatchObject({ resource: "groups" });
  });

  it("names the time budget and tells the analyst how to narrow a query that ran out of time (#3457)", async () => {
    // A controlled clock: every storage page read costs 3 s of wall time.
    let clock = 1_000_000;
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => clock);
    try {
      const events = Array.from({ length: 6 }, (_, index) => event(`e${index}`));
      const slowSource = (): HuntEventSource => {
        const { source } = sourceFor(events);
        return {
          readPage: async (request) => {
            clock += 3_000;
            return source.readPage(request);
          },
        };
      };
      const run = (maxDurationMs?: number) =>
        executeHuntQuery({
          caseId: "c1",
          dataset: "super",
          parsed: parseHuntQuery('description contains "nothing-matches"'),
          source: slowSource(),
          limits: { scanPageSize: 2, ...(maxDurationMs === undefined ? {} : { maxDurationMs }) },
        });

      const error = await run().catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(HuntQueryLimitError);
      const message = (error as Error).message;
      expect(message).toContain("5000 ms");
      expect(message).toContain("AND");
      for (const field of ["severity", "mitre.technique", "timestamp"]) {
        expect(message).toContain(field);
      }
      expect(message).toContain("ioc =");
      expect(message).toContain("DFIR_HUNT_QUERY_TIMEOUT_MS");
      expect(error).toMatchObject({ code: "resource_limit", resource: "execution time" });

      // The same workload finishes once the budget is raised.
      const result = await run(20_000);
      expect(result.matched).toBe(0);
      expect(result.scanned).toBe(6);
    } finally {
      nowSpy.mockRestore();
    }
  });

  // #4384: a case may keep every row, so a hunt reads them all; only the time limit stops it.
  it.each([
    'description contains "needle"',
    "description matches /needle/",
    "description matches /needle/ | group by severity | count",
  ])("reads past 100,000 rows: %s", async (query) => {
    const rows = 100_500;
    const filler = Array.from({ length: 500 }, (_, index) => event(`e${index}`));
    const source: HuntEventSource = {
      readPage: async ({ cursor }) => {
        const start = cursor ?? 0;
        const last = start + 500 >= rows;
        const events = last ? [...filler.slice(1), event("hit", { description: "the needle" })] : filler;
        return { events, nextCursor: last ? null : start + 500 };
      },
    };
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "super",
      parsed: parseHuntQuery(query),
      source,
      limits: { maxDurationMs: 60_000, scanPageSize: 500 },
    });
    expect(result).toMatchObject({ scanned: rows, matched: 1, truncated: false });
  });

  it("performance: scans 20,000 events in bounded pages within five seconds", async () => {
    const { source, calls } = sourceFor(Array.from({ length: 20_000 }, (_, index) => event(`e${index}`)));
    const started = performance.now();
    const result = await executeHuntQuery({
      caseId: "c1",
      dataset: "forensic",
      parsed: parseHuntQuery("description exists | count"),
      source,
    });

    expect(result.rows).toEqual([{ count: 20_000 }]);
    expect(performance.now() - started).toBeLessThan(5_000);
    expect(calls.length).toBeGreaterThan(1);
    expect(calls.every((call) => call.limit <= 500)).toBe(true);
  });

  it("cancels between bounded pages", async () => {
    const controller = new AbortController();
    const source: HuntEventSource = {
      readPage: async () => {
        controller.abort();
        return {
          events: [event("e1")],
          nextCursor: 1,
        };
      },
    };
    await expect(
      executeHuntQuery({
        caseId: "c1",
        dataset: "forensic",
        parsed: parseHuntQuery("description exists | count"),
        source,
        signal: controller.signal,
      }),
    ).rejects.toBeInstanceOf(HuntQueryCancelledError);
  });
  it("stops a slow regex scan at the time limit inside a page, not only between pages (#3862)", async () => {
    // Every clock read costs 100 ms, so only the per-row deadline can see the budget run out: the
    // between-page checks happen a handful of times for this one-page source.
    let clock = 1_000_000;
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => (clock += 100));
    try {
      const events = Array.from({ length: 50 }, (_, index) => event(`e${index}`));
      const source: HuntEventSource = {
        readPage: async () => ({ events, nextCursor: null }),
      };
      const error = await executeHuntQuery({
        caseId: "c1",
        dataset: "super",
        parsed: parseHuntQuery("description matches /event e/"),
        source,
        limit: 1_000,
        limits: { maxDurationMs: 1_000, scanPageSize: 500 },
      }).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(HuntQueryLimitError);
      expect(error).toMatchObject({ code: "resource_limit", resource: "execution time" });
    } finally {
      nowSpy.mockRestore();
    }
  });

  describe("long-field regex hunts (#3880)", () => {
    const longPathList = (minLength: number): string => {
      const parts: string[] = [];
      for (let index = 0; parts.join(";").length < minLength; index++) {
        parts.push(`C:\\Users\\analyst\\AppData\\Local\\Temp\\sub${index}\\file${index}.dll`);
      }
      return parts.join(";");
    };

    it("answers the reported two-wildcard hunt on a 16k-character field quickly", async () => {
      const miss = event("miss", { description: longPathList(16_000) });
      const hit = event("hit", { description: `${longPathList(16_000)};C:\\Temp\\x\\evil.exe` });
      const started = performance.now();
      const result = await executeHuntQuery({
        caseId: "c1",
        dataset: "super",
        parsed: parseHuntQuery(String.raw`description matches /.*\\temp\\.*evil\.exe/i`),
        source: sourceFor([miss, hit]).source,
      });
      expect(result.events.map((item) => item.id)).toEqual(["hit"]);
      expect(performance.now() - started).toBeLessThan(2_000);
    });

    it("stops a slow regex inside one long field at the time limit instead of hanging", async () => {
      const started = performance.now();
      const error = await executeHuntQuery({
        caseId: "c1",
        dataset: "super",
        parsed: parseHuntQuery("description matches /temp.*sub.*evil/i"),
        source: sourceFor([event("long", { description: longPathList(30_000) })]).source,
        limits: { maxDurationMs: 300 },
      }).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(HuntQueryLimitError);
      expect(error).toMatchObject({ code: "resource_limit", resource: "execution time" });
      expect(performance.now() - started).toBeLessThan(1_500);
    });
  });
});
