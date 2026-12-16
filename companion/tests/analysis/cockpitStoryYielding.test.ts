import { describe, it, expect } from "vitest";
import { deriveCockpitStory, type CockpitStory } from "../../src/analysis/cockpitStory.js";
import { deriveCockpitStoryYielding } from "../../src/analysis/cockpitStoryYielding.js";
import { buildHostAliasIndex, canonicalHostName } from "../../src/analysis/hostAlias.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type InvestigationState,
  type Severity,
} from "../../src/analysis/stateTypes.js";
import { countTurns } from "./fixtures/yieldingParityFixture.js";

// #3668: the sliced story must be the one-go story, key order included, for every argument shape.
// Invented hosts and accounts only (example TLDs).

const SYNTH_AT = "2026-03-02T12:00:00.000Z";
const HOSTS = ["WS-01", "ws-01.corp.example", "DB-02", "FS-03", "JUMP-04"];
const TECHNIQUES = [["T1059.001"], ["T1021.002"], ["T1003.001"], ["T1071"], ["T1547.001"], ["T1046"], []];
const SEVERITIES: Severity[] = ["Info", "Low", "Medium", "High", "Critical"];

function event(i: number): ForensicEvent {
  const minute = String(i % 7).padStart(2, "0"); // many time ties
  const undated = i % 19 === 0;
  return {
    id: `e${i}`,
    timestamp: undated ? "" : `2026-03-01T${String(8 + (i % 9)).padStart(2, "0")}:${minute}:00Z`,
    ...(i % 6 === 0 ? { endTimestamp: `2026-03-01T${String(18 + (i % 3)).padStart(2, "0")}:00:00Z` } : {}),
    description: `[Windows.Sigma.Base] Sigma: activity ${i} by CORP\\user${i % 4} on ${HOSTS[i % HOSTS.length]}`,
    severity: SEVERITIES[(i + 1) % SEVERITIES.length], // JUMP-04 (i % 5 === 4) stays Info-only
    mitreTechniques: TECHNIQUES[i % TECHNIQUES.length],
    relatedFindingIds: i % 11 === 0 ? ["f2"] : [],
    sourceScreenshots: [],
    ...(i % 13 === 0 ? {} : { asset: HOSTS[i % HOSTS.length] }),
    ...(i % 4 === 0 ? { importedAt: i % 8 === 0 ? "2026-03-03T00:00:00Z" : "2026-03-01T00:00:00Z" } : {}),
  };
}

function finding(id: string, severity: Severity, extra: Partial<Finding> = {}): Finding {
  return {
    id,
    severity,
    title: `Finding ${id}`,
    description: `About ${id}`,
    relatedIocs: [],
    sourceScreenshots: [],
    mitreTechniques: [],
    relatedEventIds: [],
    firstSeen: "2026-03-01T08:00:00Z",
    lastUpdated: "2026-03-01T08:00:00Z",
    status: "open",
    ...extra,
  };
}

function storyState(count = 400): InvestigationState {
  return {
    ...emptyState("story-3668"),
    forensicTimeline: Array.from({ length: count }, (_, i) => event(i)),
    findings: [
      finding("f1", "Critical", { relatedEventIds: ["e1", "e2"] }),
      finding("f2", "High"),
      finding("f3", "Critical", { relatedEventIds: ["e3"], status: "dismissed" }),
    ],
    lastSummary: "The intruder came in by phishing. They moved to DB-02. Then they left.",
    attackerPath: "1. **Initial Access** — phishing\n2. **Lateral Movement** — SMB",
  };
}

const aliasIndex = () => buildHostAliasIndex([], { "ws-01": "ws-01.corp.example" });
const outOfScope = () => new Set([canonicalHostName("FS-03")]);

async function expectSame(
  state: () => InvestigationState,
  synth?: Parameters<typeof deriveCockpitStory>[1],
  alias?: () => ReturnType<typeof aliasIndex>,
  oos?: () => Set<string>,
): Promise<CockpitStory> {
  const expected = deriveCockpitStory(state(), synth, alias?.(), oos?.());
  const actual = await deriveCockpitStoryYielding(state(), synth, alias?.(), oos?.(), 0);
  expect(actual).toEqual(expected);
  expect(JSON.stringify(actual)).toBe(JSON.stringify(expected));
  return expected;
}

describe("deriveCockpitStoryYielding (#3668)", () => {
  it("equals deriveCockpitStory with no alias index and no synthesis", async () => {
    const story = await expectSame(() => storyState());
    expect(story.stages.length).toBeGreaterThan(3); // the fixture is not inert
    const named = story.stages.map((stage) => stage.finding?.id);
    expect(named).toContain("f1"); // linked by the finding's relatedEventIds
    expect(named).toContain("f2"); // linked by the events' relatedFindingIds
    expect(named).not.toContain("f3"); // dismissed
    expect(story.shape.hostsTotal).toBeGreaterThan(2);
    expect(story.shape.dwellMs).toBeGreaterThan(0);
  });

  it("equals deriveCockpitStory with an alias index that merges two spellings", async () => {
    const story = await expectSame(() => storyState(), undefined, aliasIndex);
    const plain = deriveCockpitStory(storyState());
    expect(story.shape.hostsTotal).toBeLessThan(plain.shape.hostsTotal);
  });

  it("equals deriveCockpitStory with an out-of-scope host left out", async () => {
    const story = await expectSame(() => storyState(), undefined, aliasIndex, outOfScope);
    expect(story.outOfScopeLeftOut?.events).toBeGreaterThan(0);
  });

  it("equals deriveCockpitStory with an empty out-of-scope set", async () => {
    const story = await expectSame(
      () => storyState(),
      undefined,
      undefined,
      () => new Set<string>(),
    );
    expect(story.outOfScopeLeftOut).toBeUndefined();
  });

  it("equals deriveCockpitStory with a synthesis that new rows arrived after", async () => {
    const story = await expectSame(() => storyState(), { lastSynthesizedAt: SYNTH_AT });
    expect(story.staleEventCount).toBeGreaterThan(0);
    expect(story.conclusionsOutOfDate).toBe(false);
  });

  it("equals deriveCockpitStory with conclusions marked out of date", async () => {
    const story = await expectSame(() => storyState(), {
      lastSynthesizedAt: SYNTH_AT,
      outOfDate: { reason: "finding dismissed" },
    });
    expect(story.conclusionsOutOfDate).toBe(true);
  });

  it("equals deriveCockpitStory on an Info-only timeline (an empty story)", async () => {
    const infoOnly = (): InvestigationState => {
      const s = storyState(50);
      return { ...s, forensicTimeline: s.forensicTimeline.map((e) => ({ ...e, severity: "Info" })) };
    };
    const story = await expectSame(infoOnly, { lastSynthesizedAt: SYNTH_AT });
    expect(story.stages).toEqual([]);
  });

  it("does not modify the state it reads", async () => {
    const state = storyState();
    const before = structuredClone(state);
    await deriveCockpitStoryYielding(state, { lastSynthesizedAt: SYNTH_AT }, aliasIndex(), outOfScope(), 0);
    expect(state).toEqual(before);
  });

  it("hands the event loop turns while it works, and none when the derive is one slice", async () => {
    const sliced = await countTurns(() =>
      deriveCockpitStoryYielding(storyState(), undefined, undefined, undefined, 0),
    );
    expect(sliced.turns).toBeGreaterThan(10);
    const oneGo = await countTurns(() =>
      deriveCockpitStoryYielding(storyState(20), undefined, undefined, undefined, 60_000),
    );
    expect(oneGo.turns).toBe(0);
  });
});
