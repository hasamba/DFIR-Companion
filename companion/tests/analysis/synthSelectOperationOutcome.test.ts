import { describe, it, expect, afterEach, vi } from "vitest";
import { createTimelineSelection } from "../../src/analysis/ai/synthesisPromptEvents.js";
import { selectSynthesisEventsAnnotated } from "../../src/analysis/synthSelect.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #3824: an operation with both outcomes in the window must show at least one success row. Synthetic
// app ids, VM names and RFC 5737 addresses only.

const BASE = Date.parse("2026-04-02T00:00:00Z");
const at = (seconds: number): string => new Date(BASE + seconds * 1000).toISOString();
const SUB = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-lab/providers";
const RUN_COMMAND = "Microsoft.Compute/virtualMachines/runCommand/action";
const APP = "11111111-2222-3333-4444-555555555555";

function azure(
  id: string,
  seconds: number,
  severity: Severity,
  op: string,
  outcome: "success" | "failure",
  o: { caller?: string; resource?: string; ip?: string } = {},
): ForensicEvent {
  const caller = o.caller ?? `ops${id}@example.test`;
  const ip = o.ip ?? "198.51.100.7";
  return {
    id,
    timestamp: at(seconds),
    description: `Azure Activity: ${op} by ${caller} from ${ip}${outcome === "failure" ? " [Failed]" : ""}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    canonical: {
      schemaVersion: 1,
      event: { category: "cloud", type: "activity-operation", action: op, outcome },
      actor: { kind: "account", name: caller },
      network: { source: { address: ip, provenance: "edge-observed" } },
      cloud: { provider: "azure", resource: o.resource ?? `${SUB}/Microsoft.Network/nsg-${id}` },
      evidence: { rawRecords: [{ source: "azure-activity", locator: `record:${id}` }] },
      producer: { importer: "azure-activity", parserVersion: "1", mappingVersion: "azure-activity-v1" },
    } as unknown as ForensicEvent["canonical"],
  };
}

const VMS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet"];

/**
 * One app runs Run Command on 10 VMs: 300 success rows and 60 failure rows, interleaved with the rest
 * of the activity (no busy period). As the importer writes them, a failed row's description ends
 * "[Failed]", so the failure pattern is the RARER one for the case-wide prevalence index. One VM's
 * rows sit more than an hour apart, so none collapse into a burst row.
 */
function runCommandRows(successFirst = false, start = 100_000): ForensicEvent[] {
  return Array.from({ length: 360 }, (_, i) => {
    const failed = successFirst ? i % 6 === 5 : i % 6 === 0;
    const outcome = failed ? "failure" : "success";
    const vm = `vm-${VMS[i % 10]}`;
    const row = azure(`rc-${outcome}-${i}`, start + i * 900, "High", RUN_COMMAND, outcome, {
      caller: APP,
      resource: `${SUB}/Microsoft.Compute/virtualMachines/${vm}`,
      ip: "203.0.113.9",
    });
    return {
      ...row,
      description: `Azure ${RUN_COMMAND} by ${APP} from 203.0.113.9 on ${vm}${failed ? " [Failed]" : ""}`,
    };
  });
}

/** `n` High rows of other operations, each its own pattern (one caller each), over the same span. */
function otherOps(n: number): ForensicEvent[] {
  return Array.from({ length: n }, (_, i) =>
    azure(
      `other${i}`,
      1_000 + i * 900,
      "High",
      `Microsoft.Network/networkSecurityGroups/op${i % 40}/write`,
      "success",
    ),
  );
}

/** `n` Medium rows before everything else: they take the earliest-rows reserve. */
function earlyMedium(n: number): ForensicEvent[] {
  return Array.from({ length: n }, (_, i) =>
    azure(`early${i}`, i * 30, "Medium", "Microsoft.Network/virtualNetworks/write", "success"),
  );
}

const outcomesOf = (rows: readonly ForensicEvent[]): Set<string> =>
  new Set(rows.filter((e) => e.id.startsWith("rc-")).map((e) => e.id.split("-")[1]));

const RARITY = (e: ForensicEvent): number =>
  e.id.startsWith("rc-failure") ? 1 / 60 : e.id.startsWith("rc-success") ? 1 / 300 : 1;

describe("selectSynthesisEventsAnnotated — both outcomes of one operation (#3824)", () => {
  // The case-wide rarity bias: every other row is a one-off, and the failure pattern is rarer than the
  // success pattern. The overflow ranking (severity, then rarity) seated every failure before any
  // success, so the operation reached the model as failed rows only.
  const events = [...earlyMedium(100), ...otherOps(340), ...runCommandRows()];

  it("an anchor overflow that seats only failures of an operation swaps in a success row", () => {
    const sel = selectSynthesisEventsAnnotated(events, 400, RARITY);
    expect(outcomesOf(sel.events)).toEqual(new Set(["success", "failure"]));
    expect(sel.events).toHaveLength(400);
  });

  it("the success row takes a failure row's seat, never another operation's", () => {
    const sel = selectSynthesisEventsAnnotated(events, 400, RARITY);
    const success = sel.events.filter((e) => e.id.startsWith("rc-success"));
    expect(success).toHaveLength(1);
    expect(sel.classOf.get(success[0].id)).toBe("operation");
    expect(sel.events.filter((e) => e.id.startsWith("other"))).toHaveLength(340);
  });

  it("holds inside the busy period, where the failure rows are the period's reserved share", () => {
    // The Run Command rows are the only High rows inside the period, and the failures alone overflow
    // the period's share, so every seated failure is reserved and none can give its seat up.
    const rc = runCommandRows(false, 1_000_000);
    const busyPeriod = {
      startMs: BASE + 1_000_000_000,
      endMs: BASE + 1_300_000_000,
      start: at(1_000_000),
      end: at(1_300_000),
    };
    const rows = [...earlyMedium(100), ...otherOps(340), ...rc];
    const sel = selectSynthesisEventsAnnotated(rows, 100, RARITY, [], { busyPeriod });
    const failures = sel.events.filter((e) => e.id.startsWith("rc-failure")).length;
    expect(failures).toBeGreaterThan(0);
    expect(outcomesOf(sel.events)).toEqual(new Set(["success", "failure"]));
    expect(sel.events).toHaveLength(100);
  });

  it("a pinned success row already shows the outcome, so no seat is spent on it", () => {
    const shownOutcomes = new Set([`azure|${RUN_COMMAND.toLowerCase()}|success`]);
    const sel = selectSynthesisEventsAnnotated(events, 400, RARITY, [], { shownOutcomes });
    expect(outcomesOf(sel.events)).toEqual(new Set(["failure"]));
  });

  it("a pinned failure row counts as the failure outcome when only successes are in the pool", () => {
    // The caller pins a failure row: it shows the operation (no operation seat) and its outcome.
    const successOnly = events.filter((e) => !e.id.startsWith("rc-failure"));
    const op = `azure|${RUN_COMMAND.toLowerCase()}`;
    // At this cap the one-off rows fill every anchor seat, so no success row is seated on its own.
    const sel = selectSynthesisEventsAnnotated(successOnly, 350, RARITY, [], {
      shownOperations: new Set([op]),
      shownOutcomes: new Set([`${op}|failure`]),
    });
    expect(outcomesOf(sel.events)).toEqual(new Set(["success"]));
  });

  it("an operation with one outcome in scope is left as it was", () => {
    const failuresOnly = events.filter((e) => !e.id.startsWith("rc-success"));
    const sel = selectSynthesisEventsAnnotated(failuresOnly, 400, RARITY);
    const rc = sel.events.filter((e) => e.id.startsWith("rc-"));
    expect(rc.length).toBeGreaterThan(0);
    expect(rc.every((e) => sel.classOf.get(e.id) === "anchor")).toBe(true);
  });

  it("the normal path spends a free seat, never a High anchor's", () => {
    const medium = runCommandRows().map((e) => ({ ...e, severity: "Medium" as const }));
    // 80 High rows over 40 repeated operations fit a cap of 100 with room to spare.
    const rows = [...otherOps(80), ...medium];
    const sel = selectSynthesisEventsAnnotated(rows, 100, RARITY);
    expect(sel.events.filter((e) => e.id.startsWith("other"))).toHaveLength(80);
    expect(outcomesOf(sel.events)).toEqual(new Set(["success", "failure"]));
  });

  it("the normal path (anchors fit) seats the missing outcome of a Medium operation", () => {
    const medium = runCommandRows().map((e) => ({ ...e, severity: "Medium" as const }));
    // 30 High one-offs fit; the Run Command rows are Medium and only reach the prompt by a reserve.
    const rows = [...otherOps(30), ...medium];
    const sel = selectSynthesisEventsAnnotated(rows, 40, RARITY);
    expect(outcomesOf(sel.events)).toEqual(new Set(["success", "failure"]));
  });
});

describe("createTimelineSelection — both outcomes of one operation (#3824)", () => {
  afterEach(() => vi.unstubAllEnvs());

  for (const successFirst of [false, true]) {
    it(`shows both outcomes of an operation that mostly succeeded (${successFirst ? "success" : "failure"} first)`, () => {
      vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "400");
      // Every other row is a one-off High row ahead of the Run Command activity, so the operation
      // gets only its one reserve seat.
      const events = [...otherOps(600), ...runCommandRows(successFirst, 600_000)];
      const t = createTimelineSelection({ ...emptyState("c3824"), forensicTimeline: events }, events);
      expect(outcomesOf(t.promptEvents)).toEqual(new Set(["success", "failure"]));
      expect(t.promptEvents).toHaveLength(400);
    });
  }

  it("an anchor overflow ranked by the real prevalence index still shows a success row", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "400");
    // The earliest-rows reserve goes to the Medium rows before everything; every other High row is a
    // one-off, and "[Failed]" makes the failure pattern rarer than the success pattern.
    const events = [...earlyMedium(80), ...otherOps(340), ...runCommandRows(false, 400_000)];
    const t = createTimelineSelection({ ...emptyState("c3824"), forensicTimeline: events }, events);
    expect(outcomesOf(t.promptEvents)).toEqual(new Set(["success", "failure"]));
  });

  it("tags each row of a mixed operation with the outcome counts in scope", () => {
    vi.stubEnv("DFIR_AI_SYNTH_MAX_EVENTS", "400");
    const events = [...otherOps(600), ...runCommandRows(false, 600_000)];
    const t = createTimelineSelection({ ...emptyState("c3824"), forensicTimeline: events }, events);
    const rc = t.promptEvents.filter((e) => e.id.startsWith("rc-"));
    for (const e of rc)
      expect(t.renderEvent(e)).toContain("⟨this operation in scope: 300 success, 60 failure⟩");
    const other = t.promptEvents.find((e) => e.id.startsWith("other")) as ForensicEvent;
    expect(t.renderEvent(other)).not.toContain("this operation in scope");
  });
});
