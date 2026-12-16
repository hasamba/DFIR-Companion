import { describe, it, expect } from "vitest";
import { scoreIocsFromState } from "../../src/analysis/iocRiskScore.js";
import {
  deriveIocSeverityRankYielding,
  scoreIocsFromStateYielding,
} from "../../src/analysis/iocRiskYielding.js";
import { deriveIocIndependentTools, deriveIocSources } from "../../src/analysis/iocCorroboration.js";
import {
  deriveIocIndependentToolsYielding,
  deriveIocSourcesYielding,
} from "../../src/analysis/iocCorroborationYielding.js";
import { deriveIocSeverityRank } from "../../src/analysis/iocProvenance.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { countTurns, parityState } from "./fixtures/yieldingParityFixture.js";

// #3664: the sliced IOC-risk scoring and its per-event passes must give the one-go answers.
describe("IOC corroboration and severity passes in slices (#3664)", () => {
  it("each pass equals its one-go original", async () => {
    const { iocs, forensicTimeline: events } = parityState();
    const sources = deriveIocSources(iocs, events);
    expect(Object.values(sources).some((s) => s.length >= 2)).toBe(true); // not inert
    expect(await deriveIocSourcesYielding(iocs, events, 0)).toEqual(sources);
    expect(await deriveIocIndependentToolsYielding(iocs, events, 0)).toEqual(
      deriveIocIndependentTools(iocs, events),
    );
    expect(await deriveIocSeverityRankYielding(iocs, events, 0)).toEqual(deriveIocSeverityRank(iocs, events));
  });

  it("empty inputs give the same empty answers", async () => {
    const { iocs, forensicTimeline: events } = parityState(10);
    expect(await deriveIocSourcesYielding([], events, 0)).toEqual(deriveIocSources([], events));
    expect(await deriveIocIndependentToolsYielding(iocs, [], 0)).toEqual(deriveIocIndependentTools(iocs, []));
  });
});

describe("scoreIocsFromStateYielding (#3664)", () => {
  it("equals scoreIocsFromState, without and with the KEV / NSRL / whitelist context", async () => {
    const plain = scoreIocsFromState(parityState());
    expect(new Set(Object.values(plain).map((r) => r.score)).size).toBeGreaterThan(1); // not inert
    expect(await scoreIocsFromStateYielding(parityState(), {}, 0)).toEqual(plain);
    const opts = {
      nsrlHashes: new Set(["aa".repeat(32)]),
      whitelistRules: [{ id: "w1", type: "ip", value: "198.51.100.23", createdAt: "2026-01-01T00:00:00Z" }],
    } as never;
    expect(await scoreIocsFromStateYielding(parityState(), opts, 0)).toEqual(
      scoreIocsFromState(parityState(), opts),
    );
  });

  it("an empty case scores to the same empty answer", async () => {
    expect(await scoreIocsFromStateYielding(emptyState("c"), {}, 0)).toEqual(
      scoreIocsFromState(emptyState("c")),
    );
  });

  it("hands the event loop turns while it works", async () => {
    const { turns } = await countTurns(() => scoreIocsFromStateYielding(parityState(), {}, 0));
    expect(turns).toBeGreaterThan(10);
  });
});
