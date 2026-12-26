import { describe, it, expect, afterEach, vi } from "vitest";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { buildSynthesisPrompt } from "../../src/analysis/ai/synthesisPrompt.js";
import { selectSynthesisEventsAnnotated, type SelectionClass } from "../../src/analysis/synthSelect.js";
import { findBusyPeriod, inBusyPeriod } from "../../src/analysis/synthBusyPeriod.js";
import { hourSpread, spreadRows, type HourSpread } from "../../src/analysis/synthHourSpread.js";
import { cloudOperationKey } from "../../src/analysis/synthSelectOperation.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";

// #4148: on a long case the busiest hour and the earliest-first tie-break took every High seat, so
// whole hours with High rows had no line in the prompt.

const BASE = Date.parse("2026-03-08T00:00:00Z");
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const hourOf = (e: { timestamp: string }): number => Math.floor((Date.parse(e.timestamp) - BASE) / HOUR);

// Letters, not digits: burst grouping folds numbers, so "tool 1" and "tool 2" would be one burst.
const word = (i: number): string =>
  [i % 26, Math.floor(i / 26) % 26, Math.floor(i / 676) % 26]
    .map((n) => String.fromCharCode(97 + n))
    .join("");

function ev(id: string, ms: number, severity: Severity, extra: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: new Date(BASE + ms).toISOString(),
    description: `Suspicious tool ${id.replace(/\d+/g, (n) => word(Number(n)))}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...extra,
  };
}

function cloud(id: string, ms: number, severity: Severity, op: string): ForensicEvent {
  return ev(id, ms, severity, {
    canonical: {
      schemaVersion: 1,
      event: { category: "cloud", type: "directory-change", action: op },
      evidence: { rawRecords: [{ source: "m365-ual", locator: "record:1" }] },
      producer: { importer: "m365", parserVersion: "1", mappingVersion: "test" },
    } as unknown as ForensicEvent["canonical"],
  });
}

const HOSTS = ["host-01", "host-02", "host-03", "host-04"];

/** 1,500 High rows in the first hour, then 12 in each of five later hours, over four hosts. */
function sixHours(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let i = 0; i < 1500; i++) out.push(ev(`flood-${i}`, i * 2_000, "High", { asset: HOSTS[i % 4] }));
  for (let h = 1; h < 6; h++)
    for (let i = 0; i < 12; i++)
      out.push(ev(`later-${h * 100 + i}`, 2 * h * HOUR + i * MINUTE, "High", { asset: HOSTS[i % 4] }));
  return out;
}

const timeline = (events: ForensicEvent[]) =>
  createTimelineSelection({ ...emptyState("c4148"), forensicTimeline: events }, events);

const highHours = (events: readonly ForensicEvent[]): number[] =>
  [...new Set(events.filter((e) => e.severity === "High").map(hourOf))].sort((a, b) => a - b);

/** A spread over ungrouped rows. */
const plainSpread = (events: readonly ForensicEvent[]): HourSpread =>
  hourSpread({ events, membersOf: new Map(), hostOf: (raw) => raw.toLowerCase() });

const ids = (events: readonly ForensicEvent[]): string[] => events.map((e) => e.id);

afterEach(() => vi.unstubAllEnvs());

describe("every hour with a High row gets a prompt line (#4148)", () => {
  it.each([600, 430, 120, 40])("six hours, four hosts, one flooded hour, %i lines", (cap) => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    const events = sixHours();
    const t = timeline(events);
    t.fitTo(cap);
    expect(t.promptEvents.length).toBeLessThanOrEqual(cap);
    expect(highHours(t.promptEvents)).toEqual(highHours(events));
    if (cap < 120) return;
    for (const h of highHours(events)) {
      const hosts = new Set(t.promptEvents.filter((e) => hourOf(e) === h).map((e) => e.asset));
      expect(hosts.size).toBe(4);
    }
  });

  it("holds when the activity has no busiest period", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "60");
    const events = Array.from({ length: 240 }, (_, i) => ev(`even-${i}`, i * 6 * MINUTE, "High"));
    const t = timeline(events);
    expect(t.busyPeriod).toBeNull();
    expect(t.promptEvents).toHaveLength(60);
    // 24 hours do not fit the reserve one by one, so wider periods are covered.
    expect(new Set(t.promptEvents.map((e) => Math.floor(hourOf(e) / 4))).size).toBe(6);
  });

  it("shows in the rendered prompt after it is cut to a small context", async () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "600");
    vi.stubEnv("DFIR_AI_CONTEXT_TOKENS", "40000");
    const events = sixHours();
    const ctx = { opts: {}, getKevCatalog: async () => undefined };
    const { userPrompt } = await buildSynthesisPrompt(ctx as never, {
      caseId: "c4148",
      state: { ...emptyState("c4148"), forensicTimeline: events },
      scope: { start: null, end: null },
      markers: [],
      inWindowEvents: events,
      scopedEvents: events,
      observationsBlock: "",
      notebookBlock: "",
      analystHypothesesBlock: "",
      refutedHypothesesBlock: "",
      priorHuntsBlock: "",
      playbookProgressBlock: "",
      incidentTypeBlock: "",
    });
    const lines = [...userPrompt.matchAll(/^~?\[(?:flood|later)-\d+\] (\S+) \[High\]/gm)];
    expect(lines.length).toBeLessThan(600);
    const hours = new Set(lines.map((m) => hourOf({ timestamp: m[1] })));
    expect([...hours].sort((a, b) => a - b)).toEqual(highHours(events));
  });
});

describe("the other seats keep their places", () => {
  const rows = [
    ...sixHours(),
    ...Array.from({ length: 20 }, (_, i) => ev(`crit-${i}`, i * 30 * MINUTE + 5_000, "Critical")),
    ...Array.from({ length: 30 }, (_, i) => ev(`med-${i}`, i * MINUTE + 7_000, "Medium")),
    ...Array.from({ length: 10 }, (_, i) =>
      cloud(`op-${i}`, 3 * HOUR + i * MINUTE, "Low", `Operation ${word(i)}`),
    ),
    ...Array.from({ length: 40 }, (_, i) =>
      cloud(`consent-${i}`, i * 40_000 + 9_000, "High", "Consent to application"),
    ),
    ...Array.from({ length: 5 }, (_, i) => ev(`quiet-${i}`, 5 * HOUR + i * MINUTE, "Low")),
  ];
  const seats = rows.filter((e) => e.id.startsWith("quiet")).map((event) => ({ event, shadowedBy: [] }));
  const busyPeriod = findBusyPeriod(rows)!;
  const run = (spread?: HourSpread) =>
    selectSynthesisEventsAnnotated(rows, 200, undefined, seats, { busyPeriod, spread });

  it("keeps every Critical, half the seats for the busiest period, and every reserve", () => {
    const before = run();
    const after = run(plainSpread(rows));
    expect(after.events).toHaveLength(200);
    expect(after.counts).toEqual(before.counts);
    expect(after.counts.operation).toBeGreaterThan(0);
    expect(after.counts.command).toBe(5);
    expect(after.events.filter((e) => e.severity === "Critical")).toHaveLength(20);
    const high = after.events.filter((e) => after.classOf.get(e.id) === "anchor" && e.severity === "High");
    const inside = high.filter((e) => inBusyPeriod(e, busyPeriod));
    expect(inside.length).toBeGreaterThanOrEqual(Math.floor(high.length / 2));
    expect(highHours(before.events)).not.toEqual(highHours(rows));
    expect(highHours(after.events)).toEqual(highHours(rows));
  });

  it("changes nothing when the pool fits, or when no row is High", () => {
    const small = rows.slice(0, 50);
    const quiet = rows.filter((e) => e.severity !== "High" && e.severity !== "Critical");
    for (const [pool, cap] of [
      [small, 60],
      [quiet, 20],
    ] as const) {
      const a = selectSynthesisEventsAnnotated([...pool], cap);
      const b = selectSynthesisEventsAnnotated([...pool], cap, undefined, [], { spread: plainSpread(pool) });
      expect(ids(b.events)).toEqual(ids(a.events));
    }
  });

  it("near the cap, a repeated cloud row alone in its hour keeps its line and operations keep theirs", () => {
    const op = (id: string, ms: number): ForensicEvent => cloud(id, ms, "High", "Consent to application");
    const pool = [
      ...Array.from({ length: 50 }, (_, i) => op(`consent-${i}`, i * MINUTE)),
      ...Array.from({ length: 4 }, (_, i) => op(`late-${i}`, (4 + 2 * i) * HOUR)),
      ...Array.from({ length: 12 }, (_, i) =>
        cloud(`other-${i}`, HOUR + i * MINUTE, "Low", `Operation ${word(i)}`),
      ),
      ...Array.from({ length: 30 }, (_, i) => ev(`low-${i}`, i * 9 * MINUTE + 1_000, "Low")),
    ];
    const before = selectSynthesisEventsAnnotated(pool, 60);
    const after = selectSynthesisEventsAnnotated(pool, 60, undefined, [], { spread: plainSpread(pool) });
    expect(ids(before.events).filter((id) => id.startsWith("late")).length).toBeLessThan(4);
    expect(ids(after.events).filter((id) => id.startsWith("late"))).toHaveLength(4);
    expect(after.counts).toEqual(before.counts);
    expect(new Set(after.events.map(cloudOperationKey)).size).toBe(
      new Set(before.events.map(cloudOperationKey)).size,
    );
  });

  it("near the cap, showing an operation's failure does not empty an hour", () => {
    const run = (id: string, ms: number, severity: Severity, outcome: string): ForensicEvent => {
      const e = cloud(id, ms, severity, "Consent to application");
      return { ...e, canonical: { ...e.canonical!, event: { ...e.canonical!.event, outcome } } };
    };
    const pool = [
      ...Array.from({ length: 56 }, (_, i) => run(`consent-${i}`, i * MINUTE, "High", "success")),
      ...Array.from({ length: 4 }, (_, i) => run(`late-${i}`, (4 + 2 * i) * HOUR, "High", "success")),
      run("failed", 2 * HOUR, "Medium", "failure"),
      ...Array.from({ length: 30 }, (_, i) => ev(`low-${i}`, i * 9 * MINUTE + 1_000, "Low")),
    ];
    const sel = selectSynthesisEventsAnnotated(pool, 60, undefined, [], { spread: plainSpread(pool) });
    expect(ids(sel.events)).toContain("failed");
    expect(ids(sel.events).filter((id) => id.startsWith("late"))).toHaveLength(4);
  });

  it("near the cap, repeated rows still give way when every one is alone in its hour", () => {
    const pool = [
      ...Array.from({ length: 58 }, (_, i) =>
        cloud(`consent-${i}`, i * HOUR, "High", "Consent to application"),
      ),
      ...Array.from({ length: 12 }, (_, i) =>
        cloud(`other-${i}`, i * HOUR + 1, "Low", `Operation ${word(i)}`),
      ),
    ];
    const count = (spread?: HourSpread): Record<SelectionClass, number> =>
      selectSynthesisEventsAnnotated(pool, 60, undefined, [], { spread }).counts;
    expect(count(plainSpread(pool)).operation).toBe(count().operation);
  });
});

describe("spreadRows", () => {
  it("counts an hour only a group's members reach, but not one with a High row of its own", () => {
    const group = [0, 1, 2, 3].map((h) => ev(`run-${h}`, h * HOUR + 50 * MINUTE, "High"));
    const own = ev("own-2", 2 * HOUR + MINUTE, "High");
    const spread = hourSpread({
      events: [...group, own],
      membersOf: new Map([["run-0", ids(group)]]),
      hostOf: (raw) => raw,
    });
    expect(ids(spreadRows([group[0], own], [group[0]], 5, spread))).toEqual(["own-2"]);
    // The group is not held: one line covers hours 0, 1 and 3.
    expect(ids(spreadRows([group[0], own], [], 5, spread))).toEqual(["run-0", "own-2"]);
  });

  it("covers wider periods when the hours outnumber the seats", () => {
    const rows = Array.from({ length: 40 * 24 }, (_, i) => ev(`day-${i}`, i * HOUR, "High"));
    const picked = spreadRows(rows, [], 50, plainSpread(rows));
    expect(picked.length).toBeLessThanOrEqual(50);
    expect(new Set(picked.map((e) => Math.floor(hourOf(e) / 24))).size).toBe(40);
  });

  it("prefers a kind of action the hour does not show yet", () => {
    const row = (id: string, minute: number, asset: string, technique: string): ForensicEvent =>
      ev(id, minute * MINUTE, "High", { asset, mitreTechniques: [technique] });
    const rows = [
      row("a", 0, "host-01", "T1059"),
      row("b", 1, "host-02", "T1059"),
      row("c", 2, "host-03", "T1003"),
    ];
    expect(ids(spreadRows(rows, [rows[0]], 1, plainSpread(rows)))).toEqual(["c"]);
    expect(ids(spreadRows(rows, [rows[0]], 2, plainSpread(rows)))).toEqual(["c", "b"]);
  });

  it("gives no hour to undated rows or rows dated at collection", () => {
    const snapshot = ev("snap", 9 * HOUR, "High", {
      artifactName: "MES inbox rules snapshot",
      description: "Inbox rule forwards mail; state observed at collection; history unknown",
    });
    const undated = { ...ev("undated", 0, "High"), timestamp: "" };
    const real = ev("real", 0, "High");
    const rows = [real, undated, snapshot];
    expect(ids(spreadRows(rows, [], 5, plainSpread(rows)))).toEqual(["real"]);
  });

  it("takes no seat for an hour a pinned row already shows", () => {
    const rows = [ev("a", 0, "High"), ev("b", HOUR, "High")];
    const pin = ev("pin", HOUR + MINUTE, "High");
    const spread = { ...plainSpread([...rows, pin]), shown: [pin] };
    expect(ids(spreadRows(rows, [], 5, spread))).toEqual(["a"]);
  });

  it("gives the same selection for shuffled input", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "120");
    const events = sixHours();
    const shuffled = [...events].sort(
      (a, b) => word(a.id.length * 7).localeCompare(word(b.id.length * 7)) || b.id.localeCompare(a.id),
    );
    expect(ids(timeline(shuffled).promptEvents)).toEqual(ids(timeline(events).promptEvents));
  });
});
