import { describe, it, expect, afterEach, vi } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { pairExtensionCompletions } from "../../src/analysis/synthExtensionCompletion.js";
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

  it("states a failed completion on the start row", () => {
    const events = [start(), done({ status: "Failed" })];
    const t = prompt(events);
    expect(t.promptEvents.map((e) => e.id)).toEqual(["start"]);
    expect(t.renderEvent(t.promptEvents[0])).toContain(": failure");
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

  it("never drops a row graded above its start, or an aggregate of several completions", () => {
    expect(paired({ ...start(), severity: "Low" }, done())).toEqual([]);
    expect(paired(start(), { ...done(), count: 3 })).toEqual([]);
  });

  it("leaves other operations alone", () => {
    const op = "Microsoft.Compute/virtualMachines/write";
    expect(paired(start({ op }), done({ op }))).toEqual([]);
  });
});
