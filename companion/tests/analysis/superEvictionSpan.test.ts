import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { mergeEvictions, type SuperEviction } from "../../src/analysis/superEvictionHold.js";
import { compareTimes, earliestTime, latestTime } from "../../src/analysis/timeOrder.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4126: the span of the rows the cap dropped was ordered as text, where "08:00:00.4Z" comes before
// "08:00:00Z", so the report could end before a row it had dropped.

const WHOLE = "2026-03-01T08:00:00Z";
const FRACTION = "2026-03-01T08:00:00.4Z";

const row = (id: string, timestamp: string): ForensicEvent => ({
  id,
  timestamp,
  description: `row ${id}`,
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});
const rowsAt = (times: readonly string[]): ForensicEvent[] => times.map((t, i) => row(`r${i}`, t));
const KEPT = row("kept", "2026-02-01T00:00:00Z"); // the cap of 1 keeps the last row in

describe("the span of the rows the cap dropped (#4126)", () => {
  let root: string;
  let store: SuperTimelineStore;
  let seq = 0;
  let caseId: string;
  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-evict-span-"));
    const cases = new CaseStore(root);
    caseId = `c${seq++}`;
    await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 1);
  });
  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });

  const dropped = async (times: readonly string[]): Promise<SuperEviction> =>
    (await store.appendReporting(caseId, [...rowsAt(times), KEPT])).evicted;

  const lists: Array<[string, string[], string, string]> = [
    ["whole seconds and fractions", [WHOLE, FRACTION], WHOLE, FRACTION],
    [
      "digits past the millisecond",
      ["2026-03-01T08:00:00.1234567Z", "2026-03-01T08:00:00.123Z", "2026-03-01T08:00:00.1234Z"],
      "2026-03-01T08:00:00.123Z",
      "2026-03-01T08:00:00.1234567Z",
    ],
    [
      "a time with an offset",
      ["2026-03-01T09:30:00+02:00", WHOLE, "2026-03-01T05:00:00-05:00"],
      "2026-03-01T09:30:00+02:00",
      "2026-03-01T05:00:00-05:00",
    ],
    [
      "an offset with digits past the millisecond",
      ["2026-03-01T08:00:00.1235Z", "2026-03-01T10:00:00.1239+02:00", "2026-03-01T08:00:00.1231+00:00"],
      "2026-03-01T08:00:00.1231+00:00",
      "2026-03-01T10:00:00.1239+02:00",
    ],
    [
      "an offset without a colon",
      ["2026-03-01T08:00:00.1235Z", "2026-03-01T08:00:00.123900+0000", "2026-03-01T03:00:00.123100-0500"],
      "2026-03-01T03:00:00.123100-0500",
      "2026-03-01T08:00:00.123900+0000",
    ],
    [
      "an offset SQLite does not read, and a time before 1970",
      [WHOLE, "2026-03-01T23:00:00.2+15:00", "1969-12-31T23:59:58.25+00:00", "1969-12-31T23:59:58.5Z"],
      "1969-12-31T23:59:58.25+00:00",
      "2026-03-01T23:00:00.2+15:00",
    ],
    // Read as UTC, whatever zone the server runs in.
    [
      "times without a zone",
      ["2026-03-01 08:00:00.5", WHOLE, "2026-03-01T07:59", "2026-03-01T08:00:00.1"],
      "2026-03-01T07:59",
      "2026-03-01 08:00:00.5",
    ],
    ["a date with no time", ["2026-03-01", FRACTION], "2026-03-01", FRACTION],
    ["text that is not a time", ["n/a", FRACTION, "", WHOLE, "-"], WHOLE, FRACTION],
  ];

  for (const [name, times, from, to] of lists) {
    for (const [order, list] of [
      ["as listed", times],
      ["reversed", [...times].reverse()],
    ] as const) {
      it(`covers ${name}, ${order}`, async () => {
        const evicted = await dropped(list);
        expect(evicted).toEqual({ count: list.length, setAside: 0, from, to });
        // The same ends as the shared time order, which the merge of two reports uses.
        expect(compareTimes(evicted.from, earliestTime(list) ?? "")).toBe(0);
        expect(compareTimes(evicted.to, latestTime(list) ?? "")).toBe(0);
        expect((await store.meta(caseId)).lastEviction).toMatchObject({ count: list.length, from, to });
      });
    }
  }

  it("has no span when no dropped row has a readable time", async () => {
    expect(await dropped(["n/a", "", "-"])).toEqual({ count: 3, setAside: 0, from: "", to: "" });
  });

  it("covers only the rows a held import really dropped", async () => {
    await store.appendReporting(caseId, [row("held", "2026-01-01T00:00:00Z")]);
    const run = [row("a", FRACTION), row("b", WHOLE), KEPT];
    const { evicted } = await store.appendReporting(caseId, run, { holdRowId: 1 });
    expect(evicted).toEqual({ count: 2, setAside: 0, from: WHOLE, to: FRACTION });
  });
});

describe("the span of two reports added together (#4126)", () => {
  const report = (from: string, to: string): SuperEviction => ({ count: 1, setAside: 0, from, to });

  it("runs from the first to the last moment in either order", () => {
    const [a, b] = [report(WHOLE, WHOLE), report(FRACTION, FRACTION)];
    const both = { count: 2, setAside: 0, from: WHOLE, to: FRACTION };
    expect(mergeEvictions(a, b)).toEqual(both);
    expect(mergeEvictions(b, a)).toEqual(both);
  });

  it("takes nothing from a report without a span", () => {
    expect(mergeEvictions(report("", ""), report(WHOLE, FRACTION))).toMatchObject({
      from: WHOLE,
      to: FRACTION,
    });
    expect(mergeEvictions(report("", ""), report("", ""))).toMatchObject({ count: 2, from: "", to: "" });
  });
});
