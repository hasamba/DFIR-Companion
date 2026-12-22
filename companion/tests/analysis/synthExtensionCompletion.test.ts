import { describe, it, expect, afterEach, vi } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { pairExtensionCompletions, seatStartRows } from "../../src/analysis/synthExtensionCompletion.js";
import { emptyCounts } from "../../src/analysis/ai/synthSelectClass.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";

// #4009: the Activity Log writes one VM extension write as a start row (caller address) and a later
// completion row (none). The prompt must send the start row. Synthetic ids, names and RFC 5737
// addresses only.

const SUB = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-lab/providers";
const WRITE = "Microsoft.Compute/virtualMachines/extensions/write";
const EXT = `${SUB}/Microsoft.Compute/virtualMachines/vm-dc/extensions/SetupScript`;
const START = "2026-04-01T23:45:00Z";
const DONE = "2026-04-02T01:17:00Z";

interface RecordOpts {
  time: string;
  ip?: string;
  status?: string;
  resource?: string;
  caller?: string;
  op?: string;
  n?: number;
}

const record = (o: RecordOpts): Record<string, unknown> => ({
  eventTimestamp: o.time,
  operationName: { value: o.op ?? WRITE },
  status: { value: o.status ?? "Started" },
  caller: o.caller ?? "deploy-app",
  resourceId: o.resource ?? EXT,
  eventDataId: `evt-${o.n ?? 0}-${o.time}`,
  ...(o.ip ? { httpRequest: { clientIpAddress: o.ip } } : {}),
});

/** Rows as the real importer writes them, one upload per record so nothing aggregates. */
const imported = (id: string, o: RecordOpts): ForensicEvent => {
  const [row] = parseCloudActivity(JSON.stringify([record(o)])).events;
  return { ...row, id, relatedFindingIds: [], sourceScreenshots: [] };
};

const start = (o: Partial<RecordOpts> = {}): ForensicEvent =>
  imported("start", { time: START, ip: "203.0.113.9", ...o });
const done = (o: Partial<RecordOpts> = {}): ForensicEvent =>
  imported("done", { time: DONE, status: "Succeeded", ...o });

/** A failed completion as the importer writes it beside a start whose call id is "c-a". */
const failedRow = (callId: string): ForensicEvent => {
  const records = [
    { ...record({ time: START, ip: "203.0.113.9" }), correlationId: "c-a" },
    { ...record({ time: DONE, status: "Failed" }), ...(callId ? { correlationId: callId } : {}) },
  ];
  const row = parseCloudActivity(JSON.stringify(records)).events.find((e) =>
    e.timestamp.startsWith("2026-04-02"),
  )!;
  return { ...row, id: "done", relatedFindingIds: [], sourceScreenshots: [] };
};

function other(id: string, ms: number, severity: Severity, op: string, resource: string): ForensicEvent {
  const row = imported(id, {
    time: new Date(ms).toISOString(),
    ip: "198.51.100.7",
    op,
    resource,
    caller: `ops-${id}@example.test`,
    status: "Succeeded",
  });
  return { ...row, severity };
}

/** A busy hour after midnight that overflows the cap, plus another extension write among its anchors. */
function busyCase(extra: ForensicEvent[]): ForensicEvent[] {
  const hour = Date.parse("2026-04-02T01:00:00Z");
  const nsg = `${SUB}/Microsoft.Network/networkSecurityGroups/nsg`;
  const flood = Array.from({ length: 200 }, (_, i) =>
    other(`nsg${i}`, hour + i * 15_000, "High", "Microsoft.Network/networkSecurityGroups/write", nsg),
  );
  const early = other(
    "early",
    Date.parse("2026-03-28T10:00:00Z"),
    "High",
    "Microsoft.Sql/servers/write",
    nsg,
  );
  const agent = `${SUB}/Microsoft.Compute/virtualMachines/vm-web/extensions/Agent`;
  const otherWrite = other("agent", hour + 30_000, "High", WRITE, agent);
  // Older quiet rows, so the start row is not one of the earliest rows the overflow branch keeps.
  const quiet = Array.from({ length: 40 }, (_, i) =>
    other(
      `quiet${i}`,
      Date.parse("2026-03-29T00:00:00Z") + i * 60_000,
      "Low",
      "Microsoft.Web/sites/write",
      nsg,
    ),
  );
  return [...flood, early, otherWrite, ...quiet, ...extra];
}

const prompt = (events: ForensicEvent[]) =>
  createTimelineSelection({ ...emptyState("c4009"), forensicTimeline: events }, events);

describe("the prompt sends the start row of an extension write (#4009)", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("the fixture rows are what the importer writes: both Medium, only the start has the address", () => {
    expect([start().severity, done().severity]).toEqual(["Medium", "Medium"]);
    expect(start().canonical?.network?.source?.address).toBe("203.0.113.9");
    expect(done().canonical?.network?.source?.address).toBeUndefined();
  });

  it("a seat won by the completion row goes to the start row, with the end time and status", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "100");
    const t = prompt(busyCase([start(), done()]));
    const ids = t.promptEvents.map((e) => e.id);
    expect(ids).toContain("start");
    expect(ids).not.toContain("done");
    expect(t.promptEvents).toHaveLength(100);
    const line = t.renderEvent(t.promptEvents.find((e) => e.id === "start") as ForensicEvent);
    expect(line).toContain("203.0.113.9");
    expect(line).toContain("vm-dc/SetupScript");
    expect(line).toContain("completion recorded 2026-04-02T01:17:00Z: success");
    expect(t.grouping.memberIdsByRepresentative.get("start")).toContain("done");
  });

  it("fixture check: without its completion, the start row gets no seat of its own", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "100");
    expect(prompt(busyCase([start()])).promptEvents.map((e) => e.id)).not.toContain("start");
  });

  it.each([
    ["of another call", "c-b"],
    ["with no call id", ""],
  ])("sends a failed completion beside an equally graded start %s", (_name, callId) => {
    const failed = failedRow(callId);
    expect([start().severity, failed.severity]).toEqual(["Medium", "Medium"]);
    const t = prompt([start(), failed]);
    expect(t.promptEvents.map((e) => e.id)).toEqual(["start", "done"]);
    expect(t.renderEvent(t.promptEvents[0])).not.toContain("completion recorded");
    expect(t.renderEvent(t.promptEvents[1])).toContain("[Failed]");
  });

  it("keeps a failed completion of the same call visible, naming the start address", () => {
    const t = prompt([start(), failedRow("c-a")]);
    expect(t.promptEvents.map((e) => e.id)).toEqual(["start", "done"]);
    const line = t.renderEvent(t.promptEvents[1]);
    expect(line).toContain("[Failed]");
    expect(line).toContain("call started from 203.0.113.9");
  });
});

// #4014: a failed completion never gives its seat away, but when the cap leaves no room for it, the
// start the importer matched it to says so.
describe("a failed completion the prompt cap drops (#4014)", () => {
  afterEach(() => vi.unstubAllEnvs());

  // The start holds a seat of its own (High), the failed completion does not.
  const capped = (callId: string) => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "100");
    const agentFailed = other("agentFailed", Date.parse(DONE), "High", WRITE, `${EXT}Other`);
    const failure = {
      ...agentFailed,
      canonical: {
        ...agentFailed.canonical!,
        event: { ...agentFailed.canonical!.event, outcome: "failure" },
      },
    } as ForensicEvent;
    const first = { ...start(), severity: "High" as const, timestamp: "2026-03-01T00:45:00Z" };
    const shift = { timestamp: "2026-03-01T01:17:00Z", endTimestamp: undefined };
    // Rows between the two, so the completion is not one of the earliest rows that are always kept.
    const between = Array.from({ length: 40 }, (_, i) => ({
      ...other(
        `mid${i}`,
        Date.parse("2026-03-01T00:46:00Z") + i * 30_000,
        "Low",
        "Microsoft.Web/sites/write",
        EXT,
      ),
    }));
    const t = prompt(busyCase([first, ...between, { ...failedRow(callId), ...shift }, failure]));
    return { t, ids: t.promptEvents.map((e) => e.id) };
  };

  it("is stated on the start row the importer matched", () => {
    const { t, ids } = capped("c-a");
    expect(ids).toContain("start");
    expect(ids).not.toContain("done");
    const line = t.renderEvent(t.promptEvents.find((e) => e.id === "start")!);
    expect(line).toContain("completion recorded 2026-03-01T01:17:00Z: failure");
  });

  it("is not stated on a start it was not matched to", () => {
    const { t, ids } = capped("c-b");
    expect(ids).toContain("start");
    expect(t.renderEvent(t.promptEvents.find((e) => e.id === "start")!)).not.toContain("completion recorded");
  });

  it("is not repeated on the start row when both rows are sent", () => {
    const t = prompt([start(), failedRow("c-a")]);
    expect(t.promptEvents.map((e) => e.id)).toEqual(["start", "done"]);
    expect(t.renderEvent(t.promptEvents[0])).not.toContain("completion recorded");
  });
});

describe("seatStartRows (#4009)", () => {
  const selection = (events: ForensicEvent[]) => ({
    events,
    classOf: new Map(events.map((e) => [e.id, "burst" as const])),
    counts: { ...emptyCounts(), burst: events.length },
    omitted: 5,
  });
  const pairs = () => new Map([["done", start()]]);

  it("gives a seated completion's seat to its start", () => {
    const out = seatStartRows(selection([done()]), pairs());
    expect(out.events.map((e) => e.id)).toEqual(["start"]);
    expect([...out.classOf]).toEqual([["start", "burst"]]);
    expect([out.counts.burst, out.omitted]).toEqual([1, 5]);
  });

  it("drops the completion when the start is already seated", () => {
    const out = seatStartRows(selection([start(), done()]), pairs());
    expect(out.events.map((e) => e.id)).toEqual(["start"]);
    expect([out.counts.burst, out.omitted]).toEqual([1, 6]);
  });
});

describe("pairExtensionCompletions (#4009)", () => {
  const paired = (...events: ForensicEvent[]): string[] => [...pairExtensionCompletions(events).keys()];

  it("pairs the completion with its start", () => {
    expect(paired(start(), done())).toEqual(["done"]);
  });

  it("leaves rows apart when the target, caller or time window differ", () => {
    expect(paired(start(), done({ resource: `${EXT}2` }))).toEqual([]);
    expect(paired(start(), done({ caller: "other-app" }))).toEqual([]);
    expect(paired(start(), done({ time: "2026-04-02T03:00:00Z" }))).toEqual([]);
    expect(paired(start(), done({ time: "2026-04-01T23:00:00Z" }))).toEqual([]);
  });

  it("leaves them apart when the pair is ambiguous", () => {
    const second = { ...start({ ip: "203.0.113.44", n: 1 }), id: "start2" };
    expect(paired(start(), second, done())).toEqual([]);
    const again = { ...done({ n: 2 }), id: "done2" };
    expect(paired(start(), done(), again)).toEqual([]);
  });

  it("never drops a row graded above its start", () => {
    expect(paired({ ...start(), severity: "Low" }, done())).toEqual([]);
  });

  it("leaves a failed completion apart, and it does not block a successful one", () => {
    const failed = { ...done({ status: "Failed", n: 3 }), id: "failed" };
    expect(paired(start(), failed)).toEqual([]);
    expect(paired(start(), done(), failed)).toEqual(["done"]);
  });

  it("pairs an aggregated completion only when all of it is inside the window", () => {
    const span = (endTimestamp: string): ForensicEvent => ({ ...done(), count: 2, endTimestamp });
    expect(paired(start(), span("2026-04-02T01:30:00Z"))).toEqual(["done"]);
    expect(paired(start(), span("2026-04-02T05:00:00Z"))).toEqual([]);
  });

  it("pairs the rows one upload of a whole call writes", () => {
    const call = [
      record({ time: START, ip: "203.0.113.9" }),
      record({ time: "2026-04-01T23:45:02Z", ip: "203.0.113.9", status: "Accepted" }),
      record({ time: DONE, status: "Succeeded" }),
    ];
    const rows = parseCloudActivity(JSON.stringify(call)).events.map((row, i) => ({
      ...row,
      id: `row${i}`,
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));
    expect(rows).toHaveLength(2);
    expect(paired(...rows)).toHaveLength(1);
  });

  it("leaves other operations alone", () => {
    const op = "Microsoft.Compute/virtualMachines/write";
    expect(paired(start({ op }), done({ op }))).toEqual([]);
  });
});

// #4014: repeated routine installs stay merged — one start row and one completion row with counts.
describe("pairing merged rows of repeated installs (#4014)", () => {
  const rowsOf = (records: Record<string, unknown>[]): ForensicEvent[] =>
    parseCloudActivity(JSON.stringify(records)).events.map((row, i) => ({
      ...row,
      id: `row${i}`,
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));
  const release = (day: string, o: { ip?: string; id?: string; status?: string; at?: string } = {}) => {
    const id = o.id ?? `c-${day}`;
    const at = o.at ?? "10";
    return [
      { ...record({ time: `2026-04-${day}T${at}:00:00Z`, ip: o.ip ?? "198.51.100.7" }), correlationId: id },
      {
        ...record({ time: `2026-04-${day}T${at}:05:00Z`, status: o.status ?? "Succeeded" }),
        correlationId: id,
      },
    ];
  };
  const byId = (rows: ForensicEvent[]) => new Map(rows.map((r) => [r.id, r]));
  /** [completion, start] as "severity count first-day" strings. */
  const pairsOf = (rows: ForensicEvent[]): string[][] => {
    const map = byId(rows);
    const say = (e: ForensicEvent) => `${e.severity} x${e.count ?? 1} ${e.timestamp.slice(8, 10)}`;
    return [...pairExtensionCompletions(rows)]
      .map(([done, start]) => [say(map.get(done) as ForensicEvent), say(start)])
      .sort();
  };

  it("pairs every completion row of three releases, in both record orders", () => {
    const records = [...release("01"), ...release("03"), ...release("05")];
    for (const list of [records, [...records].reverse()]) {
      const rows = rowsOf(list);
      expect(rows).toHaveLength(4);
      expect(pairsOf(rows)).toEqual([
        ["Low x2 03", "Low x2 03"],
        ["Medium x1 01", "Medium x1 01"],
      ]);
    }
  });

  it("keeps a suspicious call apart from the routine ones on the same extension", () => {
    const rows = rowsOf([
      ...release("01"),
      ...release("03"),
      ...release("04", { ip: "203.0.113.50" }),
      ...release("05"),
    ]);
    expect(rows).toHaveLength(6);
    expect(pairsOf(rows)).toEqual([
      ["Low x2 03", "Low x2 03"],
      ["Medium x1 01", "Medium x1 01"],
      ["Medium x1 04", "Medium x1 04"],
    ]);
  });

  it("never swaps a suspicious completion for a routine start minutes away", () => {
    const rows = rowsOf([
      ...release("01"),
      ...release("03"),
      ...release("03", { ip: "203.0.113.50", id: "c-bad", at: "10" }),
    ]);
    const map = byId(rows);
    expect(pairExtensionCompletions(rows).size).toBe(3);
    for (const [done, start] of pairExtensionCompletions(rows)) {
      const from = start.canonical?.network?.source?.address as string;
      expect(map.get(done)?.description).toContain(`call started from ${from}`);
      expect(start.severity).toBe(map.get(done)?.severity);
    }
  });

  it("pairs the successful completions when the last release failed", () => {
    const rows = rowsOf([
      ...release("01"),
      ...release("03"),
      ...release("05"),
      ...release("07", { status: "Failed" }),
    ]);
    // The failed completion (Medium) stays on its own row; the start row also counts its start.
    expect(pairsOf(rows)).toEqual([
      ["Low x2 03", "Low x3 03"],
      ["Medium x1 01", "Medium x1 01"],
    ]);
  });

  it("does not pair a completion more than two hours after the last start", () => {
    const rows = rowsOf([...release("01"), ...release("03"), ...release("05")]);
    const late = rows.map((r) =>
      r.severity === "Low" && !r.canonical?.network?.source?.address
        ? { ...r, endTimestamp: "2026-04-05T13:00:00Z" }
        : r,
    );
    expect(pairsOf(late)).toEqual([["Medium x1 01", "Medium x1 01"]]);
  });
});
