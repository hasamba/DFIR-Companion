import { describe, expect, it } from "vitest";
import { alignTimestamps } from "../../src/analysis/clockSkew.js";
import {
  executeHuntQuery,
  HuntQueryCancelledError,
  HuntQueryLimitError,
  type HuntEventSource,
  type HuntExecutionOptions,
  type HuntIndexedPlan,
} from "../../src/analysis/huntQueryExecutor.js";
import { parseHuntQuery } from "../../src/analysis/huntQueryParser.js";
import type { HuntSequenceClock } from "../../src/analysis/huntSequenceRun.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

function event(id: string, time: string, overrides: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: time && `2026-07-31T${time}:00.000Z`,
    description: `event ${id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "ACME-DC01",
    ...overrides,
  };
}

function sourceFor(events: readonly ForensicEvent[]) {
  const plans: HuntIndexedPlan[] = [];
  const prepared: HuntIndexedPlan[] = [];
  const source: HuntEventSource = {
    prepare: async ({ plan }) => void prepared.push(plan),
    readPage: async ({ plan, cursor, limit }) => {
      plans.push(plan);
      const selected = events.filter((item) => !plan.entityId || item.id === plan.entityId);
      const start = cursor ?? 0;
      const page = selected.slice(start, start + limit);
      return { events: page, nextCursor: start + page.length < selected.length ? start + page.length : null };
    },
    getByIds: async (_request, ids) => events.filter((item) => ids.includes(item.id)),
  };
  return { source, plans, prepared };
}

function run(events: readonly ForensicEvent[], query: string, extra: Partial<HuntExecutionOptions> = {}) {
  return executeHuntQuery({
    caseId: "c1",
    dataset: "super",
    parsed: parseHuntQuery(query),
    source: sourceFor(events).source,
    limits: { scanPageSize: 2 },
    ...extra,
  });
}

const TWO = "sequence by host.name within 1h (id=a) then (id=b)";
const BY_TEXT =
  'sequence by host.name within 1h (description contains "event a") then (description contains "event b")';

describe("ordered hunt run (#4387)", () => {
  it("reads reversed rows across pages and reports the chain with its rows", async () => {
    const events = [event("b", "10:05"), event("z", "10:03"), event("a", "10:00")];
    const result = await run(events, BY_TEXT);
    expect(result.chains?.[0].steps.map((step) => [step.eventId, step.gapMs])).toEqual([
      ["a", undefined],
      ["b", 300_000],
    ]);
    expect(result).toMatchObject({ matched: 1, scanned: 3, truncated: false, nextCursor: null, rows: [] });
    expect(result.events.map((item) => item.id).sort()).toEqual(["a", "b"]);
    expect(result.notes).toEqual(["Clock correction is off."]);
  });

  it("joins a short host name with its full name", async () => {
    const events = [
      event("a", "10:00", { asset: "ACME-DC01.acme.example" }),
      event("b", "10:01", { asset: "ACME-DC01" }),
    ];
    expect((await run(events, BY_TEXT)).matched).toBe(1);
  });

  it("scans once per distinct index and gives the same chains as an unfiltered scan", async () => {
    const events = [event("b", "10:05"), event("x", "10:02"), event("a", "10:00")];
    const pushed = sourceFor(events);
    const query = "sequence by host.name within 1h (id=a) without (id=x) then (id=b)";
    const result = await run(events, query, { source: pushed.source });
    expect(pushed.plans.map((plan) => plan.entityId).sort()).toEqual(["a", "b", "x"]);
    expect(pushed.prepared.map((plan) => plan.entityId)).toEqual(["a", "b", "x"]);
    const unfiltered = await run(events, query.replace("(id=x)", '(description contains "event x")'));
    expect(result.matched).toBe(0);
    expect(unfiltered.matched).toBe(0);
  });

  it("says no chain was found, and counts rows with no time or no key", async () => {
    const events = [event("a", "10:00"), event("b", ""), event("b2", "10:05", { asset: undefined })];
    const result = await run(
      events,
      'sequence by host.name within 1h (id=a) then (description contains "event b")',
    );
    expect(result.chains).toEqual([]);
    expect(result.notes).toEqual([
      "No chain found (3 rows read; 2 matching rows left out: no time / no host.name).",
      "1 matching rows have no usable time and were left out.",
      "1 matching rows have no host.name and were left out.",
      "Clock correction is off.",
    ]);
  });

  const twoHosts = [event("a", "10:00", { asset: "ACME-DC01" }), event("b", "09:55", { asset: "ACME-WS01" })];
  const clock = (alignEnabled: boolean): HuntSequenceClock => ({
    alignEnabled,
    results: [],
    overrides: { "ACME-WS01": -600_000 },
    hosts: ["ACME-DC01", "ACME-WS01"],
  });
  const BY_DESCRIPTION = "sequence by description within 1h (id=a) then (id=b)";

  it("orders two hosts by their corrected clocks and shows the recorded time", async () => {
    const events2 = twoHosts.map((item) => ({ ...item, description: "logon" }));
    const query = BY_DESCRIPTION;
    expect((await run(events2, query, { clock: clock(false) })).matched).toBe(0);
    const result = await run(events2, query, { clock: clock(true) });
    expect(result.chains?.[0].steps[1]).toMatchObject({
      time: "2026-07-31T10:05:00.000Z",
      recordedTime: "2026-07-31T09:55:00.000Z",
      gapMs: 300_000,
    });
    expect(result.notes).toContain("Clock correction applied to 1 rows.");
    const shifted = alignTimestamps([events2[1]], new Map([["acme-ws01", -600_000]]));
    expect(shifted[0].timestamp).toBe(result.chains?.[0].steps[1].time);
  });

  it("gives the matched time of a grouped later row, with the times the row covers", async () => {
    const events = [
      event("a", "10:10"),
      event("b", "10:00", { endTimestamp: "2026-07-31T10:20:00.000Z", count: 7 }),
    ];
    const result = await run(events, TWO);
    expect(result.chains?.[0].steps[1]).toEqual({
      eventId: "b",
      time: "2026-07-31T10:20:00.000Z",
      gapMs: 600_000,
      count: 7,
      startTime: "2026-07-31T10:00:00.000Z",
      endTime: "2026-07-31T10:20:00.000Z",
    });
  });

  async function stopped(extra: Partial<HuntExecutionOptions>, query = TWO): Promise<Error> {
    const events = [event("a", "10:00"), event("b", "10:05")];
    return run(events, query, extra).then(
      () => new Error("the run finished"),
      (error: Error) => error,
    );
  }

  it("reports a time stop as incomplete, never as no match", async () => {
    const slow = sourceFor([event("a", "10:00")]).source;
    const readPage = slow.readPage.bind(slow);
    const source: HuntEventSource = {
      ...slow,
      readPage: async (request) => {
        const from = Date.now();
        while (Date.now() - from < 5);
        return readPage(request);
      },
    };
    const error = await stopped({ source, limits: { maxDurationMs: 1 } });
    expect(error).toBeInstanceOf(HuntQueryLimitError);
    expect(error.message).toMatch(/^Hunt incomplete: .*This is not "no match"\. \d+ rows were read/);
  });

  it("reports a cancel as incomplete", async () => {
    const controller = new AbortController();
    controller.abort();
    const error = await stopped({ signal: controller.signal });
    expect(error).toBeInstanceOf(HuntQueryCancelledError);
    expect(error.message).toContain('This is not "no match"');
  });

  it("stops over the matching-row cap and names the step to narrow", async () => {
    const events = [event("a", "10:00"), event("b1", "10:01"), event("b2", "10:02"), event("b3", "10:03")];
    const query = 'sequence by host.name within 1h (id=a) then (description contains "event b")';
    const error = await run(events, query, { limits: { maxSequenceCandidates: 3 } }).then(
      () => new Error("finished"),
      (caught: Error) => caught,
    );
    expect(error).toBeInstanceOf(HuntQueryLimitError);
    expect(error.message).toContain("Narrow step 2");
    expect(error.message).toContain("Hunt incomplete");
  });

  it("leaves a plain hunt's stop message as it was", async () => {
    const controller = new AbortController();
    controller.abort();
    const error = await stopped({ signal: controller.signal }, "id=a");
    expect(error.message).toBe("Query execution was cancelled");
  });
});
