import { describe, it, expect, vi } from "vitest";
import * as evidenceGraphModule from "../../src/analysis/evidenceGraph.js";
import {
  buildKnownUnknownItems,
  directiveTactics,
  type KnownUnknownsOptions,
} from "../../src/analysis/knownUnknowns.js";
import { buildKnownUnknownItemsYielding } from "../../src/analysis/knownUnknownsYielding.js";
import type { PlaybookMatch, PlaybookStepMatch } from "../../src/analysis/playbookMatch.js";
import type { IrisTactic } from "../../src/analysis/mitreTactics.js";
import type { ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";
import { countTurns, parityAliasIndex, parityState } from "./fixtures/yieldingParityFixture.js";

// A pass-through spy on the one-go evidence graph, so a test can see the sliced build never calls it.
vi.mock("../../src/analysis/evidenceGraph.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/evidenceGraph.js")>();
  return { ...real, buildEvidenceGraph: vi.fn(real.buildEvidenceGraph) };
});
const syncGraph = vi.mocked(evidenceGraphModule.buildEvidenceGraph);

function step(technique: string, tactic: IrisTactic, status: PlaybookStepMatch["status"]): PlaybookStepMatch {
  return { step: { technique, name: `step ${technique}` }, status, tactic };
}

// A missing C2 step and a missing Lateral Movement step, around a matched and an out-of-order one.
const playbookMatch: PlaybookMatch = {
  name: "Example chain",
  description: "An invented chain for the parity tests",
  score: 60,
  matchedCount: 2,
  exactCount: 2,
  outOfOrderCount: 1,
  missingCount: 2,
  scope: "case",
  steps: [
    step("T1059.001", "Execution", "matched"),
    step("T1071", "Command and Control", "missing"),
    step("T1003.001", "Credential Access", "out-of-order"),
    step("T1021.002", "Lateral Movement", "missing"),
    step("T1486", "Impact", "matched"),
  ],
};

// Scoped events that differ from the timeline: the earliest rows are left out, so Initial Access
// (earliestAsset over the scoped list) points at a different host than the full timeline would.
function scopedSubset(state: InvestigationState): ForensicEvent[] {
  return state.forensicTimeline.filter((_, i) => i % 3 !== 0 && i > 40);
}

// The tenant-log rows of a case whose host rows were filtered out of scope.
function cloudRows(): ForensicEvent[] {
  return Array.from({ length: 6 }, (_, i) => ({
    id: `c${i}`,
    timestamp: `2026-01-05T07:0${i}:00Z`,
    description: `Entra sign-in: user${i}@lab.example from 198.51.100.${i}`,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    sources: ["Entra ID"],
  }));
}

async function expectParity(
  state: () => InvestigationState,
  scoped: (s: InvestigationState) => ForensicEvent[],
  opts: () => KnownUnknownsOptions,
): Promise<void> {
  const s1 = state();
  const expected = buildKnownUnknownItems(s1, scoped(s1), opts());
  const s2 = state();
  expect(await buildKnownUnknownItemsYielding(s2, scoped(s2), opts(), 0)).toEqual(expected);
}

// #3666: the sliced build must give exactly the one-go items, for every shape it branches on.
describe("buildKnownUnknownItemsYielding (#3666)", () => {
  it.each([false, true])(
    "equals buildKnownUnknownItems with scoped events (alias index: %s)",
    async (aliased) => {
      const opts = (): KnownUnknownsOptions => (aliased ? { aliasIndex: parityAliasIndex() } : {});
      const s = parityState();
      const items = buildKnownUnknownItems(s, scopedSubset(s), opts());
      expect(items.some((i) => i.tactic === "Command and Control" && i.collect.length > 0)).toBe(true);
      expect(items.some((i) => i.tactic === "Initial Access" && i.collect.length > 0)).toBe(true);
      await expectParity(() => parityState(), scopedSubset, opts);
    },
  );

  it.each([
    [false, false],
    [false, true],
    [true, false],
    [true, true],
  ])(
    "equals it with missing C2 and Lateral Movement playbook steps (C2 covered: %s, alias: %s)",
    async (c2Covered, aliased) => {
      const opts = (): KnownUnknownsOptions => ({
        playbookMatch,
        ...(aliased ? { aliasIndex: parityAliasIndex() } : {}),
      });
      const s = parityState(600, c2Covered);
      const items = buildKnownUnknownItems(s, scopedSubset(s), opts());
      expect(items.filter((i) => i.kind === "playbook_step").map((i) => i.tactic)).toEqual([
        "Command and Control",
        "Lateral Movement",
      ]);
      expect(items.some((i) => i.kind === "uncovered_tactic" && i.tactic === "Command and Control")).toBe(
        !c2Covered,
      );
      await expectParity(() => parityState(600, c2Covered), scopedSubset, opts);
    },
  );

  it("equals it on a cloud-only scope with a missing C2 playbook step", async () => {
    const state = (): InvestigationState => {
      const s = parityState();
      return { ...s, forensicTimeline: [...cloudRows(), ...s.forensicTimeline] };
    };
    const scoped = (s: InvestigationState): ForensicEvent[] => s.forensicTimeline.slice(0, 6);
    const opts = (): KnownUnknownsOptions => ({ playbookMatch });
    const s = state();
    expect(directiveTactics(s, scoped(s), opts())).toEqual(["Command and Control", "Lateral Movement"]);
    const items = buildKnownUnknownItems(s, scoped(s), opts());
    expect(items.some((i) => i.kind === "playbook_step" && i.collect.length > 0)).toBe(true);
    expect(items.filter((i) => i.kind === "uncovered_tactic").every((i) => i.collect.length === 0)).toBe(
      true,
    );
    await expectParity(state, scoped, opts);
  });

  it("equals it on a case with no Critical/High finding (no uncovered phase)", async () => {
    const state = (): InvestigationState => {
      const s = parityState();
      return { ...s, findings: s.findings.filter((f) => f.severity !== "Critical" && f.severity !== "High") };
    };
    const s = state();
    expect(buildKnownUnknownItems(s, s.forensicTimeline).some((i) => i.kind === "uncovered_tactic")).toBe(
      false,
    );
    await expectParity(
      state,
      (x) => x.forensicTimeline,
      () => ({}),
    );
  });

  it("hands the event loop turns with a zero budget", async () => {
    const s = parityState();
    const { result, turns } = await countTurns(() =>
      buildKnownUnknownItemsYielding(s, scopedSubset(s), { playbookMatch }, 0),
    );
    expect(result.length).toBeGreaterThan(0);
    expect(turns).toBeGreaterThan(10);
  });
});

describe("buildKnownUnknownItems directive memo (#3666)", () => {
  it("gives every item its own collect list, even for one tactic asked twice", () => {
    const s = parityState();
    const items = buildKnownUnknownItems(s, s.forensicTimeline, { playbookMatch });
    const c2 = items.filter((i) => i.tactic === "Command and Control" && i.collect.length > 0);
    expect(c2).toHaveLength(2);
    expect(c2[0].collect).toEqual(c2[1].collect);
    expect(c2[0].collect).not.toBe(c2[1].collect);
    expect(c2[0].collect[0]).not.toBe(c2[1].collect[0]);
  });
});

// #3667: the Lateral Movement directives read the evidence graph; the sliced build builds it ahead.
describe("buildKnownUnknownItemsYielding: Lateral Movement (#3667)", () => {
  it.each([
    ["uncovered phase", false, false],
    ["uncovered phase, alias index", true, false],
    ["uncovered phase and missing step", false, true],
    ["uncovered phase and missing step, alias index", true, true],
  ])("equals buildKnownUnknownItems (%s), without the one-go graph", async (_l, aliased, withSteps) => {
    const opts = (): KnownUnknownsOptions => ({
      ...(withSteps ? { playbookMatch } : {}),
      ...(aliased ? { aliasIndex: parityAliasIndex() } : {}),
    });
    const s = parityState();
    expect(evidenceGraphModule.buildEvidenceGraph(s).edges.some((e) => e.type === "lateral_move")).toBe(true);
    const items = buildKnownUnknownItems(s, scopedSubset(s), opts());
    const lateral = items.filter((i) => i.tactic === "Lateral Movement" && i.collect.length > 0);
    expect(lateral.length).toBe(withSteps ? 2 : 1);
    syncGraph.mockClear();
    await expectParity(() => parityState(), scopedSubset, opts);
    expect(syncGraph).toHaveBeenCalledTimes(1); // the one-go build in expectParity, never the sliced one
  });
});
