import { describe, it, expect } from "vitest";
import { derivePlaybookTasks } from "../../src/analysis/playbook.js";
import { derivePlaybookTasksYielding } from "../../src/analysis/playbookYielding.js";
import { rankHosts } from "../../src/analysis/hostRanking.js";
import { rankHostsYielding } from "../../src/analysis/hostRankingYielding.js";
import { uncoveredCoreTactics } from "../../src/analysis/knownUnknowns.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { countTurns, parityAliasIndex, parityState } from "./fixtures/yieldingParityFixture.js";

// One host spelled two ways is two hosts in the RAW graph the C2 directives read, and one host in the
// alias-resolved graph the ranking reads: an IOC seen only under the two spellings is connective in
// the first and not in the second. Handing the C2 branch the resolved graph would change its target.
function splitHostState(): InvestigationState {
  const ev = (id: string, asset: string, severity: ForensicEvent["severity"], description: string) =>
    ({
      id,
      timestamp: `2026-01-05T08:0${id.length}:00Z`,
      description,
      severity,
      mitreTechniques: severity === "Critical" ? ["T1003.001"] : [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset,
      sources: ["Sysmon"],
    }) as ForensicEvent;
  return {
    ...emptyState("split"),
    forensicTimeline: [
      ev("a", "DB-01", "Critical", "LSASS read on DB-01"),
      ev("bb", "DB-01", "High", "dump copied"),
      ev("ccc", "WIN11", "Info", "DNS query split.only.example"),
      ev("dddd", "WIN11.lab.example", "Info", "DNS query split.only.example"),
    ],
    iocs: [{ id: "s1", type: "domain", value: "split.only.example", firstSeen: "2026-01-05T08:00:00Z" }],
    findings: [
      {
        id: "f1",
        severity: "Critical",
        title: "Credential dumping",
        description: "LSASS",
        relatedIocs: [],
        sourceScreenshots: [],
        mitreTechniques: ["T1003.001"],
        firstSeen: "2026-01-05T08:00:00Z",
        lastUpdated: "2026-01-05T08:00:00Z",
        status: "open",
      },
    ],
  };
}

// #3664: the sliced host ranking and playbook derive must give the one-go answers, for every option.
describe("rankHostsYielding (#3664)", () => {
  it.each([false, true])("equals rankHosts (alias index: %s)", async (aliased) => {
    const opts = aliased ? { aliasIndex: parityAliasIndex() } : {};
    const expected = rankHosts(parityState(), aliased ? { aliasIndex: parityAliasIndex() } : {});
    expect(expected.ranks.length).toBeGreaterThan(3);
    expect(expected.ranks.some((r) => r.connectiveIocs > 0)).toBe(true);
    expect(await rankHostsYielding(parityState(), opts, {}, 0)).toEqual(expected);
  });

  it("the alias index changes the ranking, so the aliased case is really exercised", () => {
    const plain = rankHosts(parityState()).ranks.map((r) => r.name);
    const merged = rankHosts(parityState(), { aliasIndex: parityAliasIndex() }).ranks.map((r) => r.name);
    expect(merged).not.toEqual(plain);
  });

  it("hands the event loop turns while it works", async () => {
    const { turns } = await countTurns(() => rankHostsYielding(parityState(), {}, {}, 0));
    expect(turns).toBeGreaterThan(10);
  });
});

describe("derivePlaybookTasksYielding (#3664)", () => {
  const cases = [
    { label: "defaults", c2Finding: false, aliased: false, useTemplates: false },
    { label: "an alias index", c2Finding: false, aliased: true, useTemplates: false },
    { label: "templates on", c2Finding: false, aliased: true, useTemplates: true },
    { label: "a C2 finding card (no alias index)", c2Finding: true, aliased: false, useTemplates: false },
    { label: "a C2 finding card and an alias index", c2Finding: true, aliased: true, useTemplates: false },
  ];

  it.each(cases)("equals derivePlaybookTasks with $label", async ({ c2Finding, aliased, useTemplates }) => {
    const opts = () => ({ useTemplates, ...(aliased ? { aliasIndex: parityAliasIndex() } : {}) });
    const expected = derivePlaybookTasks(parityState(600, c2Finding), opts());
    expect(expected.some((s) => s.source === "known_unknown")).toBe(true); // the fixture is not inert
    expect(await derivePlaybookTasksYielding(parityState(600, c2Finding), opts(), 0)).toEqual(expected);
  });

  it("covers both C2 paths: an uncovered C2 phase, and a C2 finding asking for its directives", () => {
    expect(uncoveredCoreTactics(parityState(600, false))).toContain("Command and Control");
    expect(uncoveredCoreTactics(parityState(600, true))).not.toContain("Command and Control");
    const seeds = derivePlaybookTasks(parityState(600, false));
    expect(seeds.some((s) => s.sourceKey === "ku:command-and-control")).toBe(true);
  });

  it("the C2 directives read the raw graph even with an alias index (split-host IOC)", async () => {
    const opts = () => ({ aliasIndex: parityAliasIndex() });
    const expected = derivePlaybookTasks(splitHostState(), opts());
    const c2 = expected.find((s) => s.sourceKey === "ku:command-and-control");
    expect(c2?.description.toLowerCase()).toContain("win11"); // the connective host, not the fallback
    expect(await derivePlaybookTasksYielding(splitHostState(), opts(), 0)).toEqual(expected);
  });

  it("does not modify the state it reads", async () => {
    const state = parityState(600, true);
    const before = structuredClone(state);
    await derivePlaybookTasksYielding(state, { aliasIndex: parityAliasIndex() }, 0);
    expect(state).toEqual(before);
  });

  it("hands the event loop turns while it works", async () => {
    const { turns } = await countTurns(() => derivePlaybookTasksYielding(parityState(), {}, 0));
    expect(turns).toBeGreaterThan(10);
  });
});
