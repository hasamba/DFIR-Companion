// #1069: DFIR_SYNTH_KNOWN_UNKNOWNS_MAX=0 must disable the known-unknowns block, per its own
// documented "0 = disable" contract in .env.example and the dashboard settings hint.
import { describe, it, expect, afterEach, vi } from "vitest";
import {
  knownUnknownItems,
  knownUnknownItemsYielding,
  knownUnknownsBlock,
  knownUnknownsForCase,
  type PromptBlockContext,
} from "../../../src/analysis/ai/promptBlocks.js";
import type { CaseStateReader } from "../../../src/analysis/hostScopeLoad.js";
import { emptyState, type Finding, type InvestigationState } from "../../../src/analysis/stateTypes.js";
import { parityAliasIndex, parityState } from "../fixtures/yieldingParityFixture.js";

function finding(id: string, severity: Finding["severity"], mitreTechniques: string[]): Finding {
  return {
    id,
    severity,
    title: id,
    description: "",
    relatedIocs: [],
    sourceScreenshots: [],
    mitreTechniques,
    firstSeen: "2026-01-01T00:00:00Z",
    lastUpdated: "2026-01-01T00:00:00Z",
    status: "open",
  };
}

// Only Impact (T1486) is covered -> the other core ATT&CK phases render as gaps, so the block is
// non-empty at the default cap and we can tell a real cap of 0 apart from "nothing to show".
const stateWithGaps: InvestigationState = {
  ...emptyState("c"),
  findings: [finding("f1", "Critical", ["T1486"])],
};

const ctx = { opts: {} } as PromptBlockContext;

afterEach(() => {
  delete process.env.DFIR_SYNTH_KNOWN_UNKNOWNS_MAX;
});

describe("knownUnknownsBlock", () => {
  it("renders the default cap when the env var is unset", async () => {
    const block = await knownUnknownsBlock(ctx, stateWithGaps, [], "c1");
    expect(block).not.toBe("");
  });

  it("DFIR_SYNTH_KNOWN_UNKNOWNS_MAX=0 disables the block", async () => {
    process.env.DFIR_SYNTH_KNOWN_UNKNOWNS_MAX = "0";
    const block = await knownUnknownsBlock(ctx, stateWithGaps, [], "c1");
    expect(block).toBe("");
  });

  it("an unset/empty/non-numeric env var falls back to the default, never to 0", async () => {
    process.env.DFIR_SYNTH_KNOWN_UNKNOWNS_MAX = "not-a-number";
    const block = await knownUnknownsBlock(ctx, stateWithGaps, [], "c1");
    expect(block).not.toBe("");
  });
});

// #3666: the panel GET builds the items in slices; it must still show exactly what synthesis sees.
describe("knownUnknownItemsYielding (#3666)", () => {
  afterEach(() => {
    vi.doUnmock("../../../src/analysis/knownUnknownsYielding.js");
    vi.resetModules();
  });

  it.each([false, true])("equals knownUnknownItems (alias index: %s)", async (aliased) => {
    const alias = aliased ? parityAliasIndex() : undefined;
    const s = parityState();
    const expected = knownUnknownItems(s, s.forensicTimeline, null, alias);
    expect(expected.length).toBeGreaterThan(0);
    const s2 = parityState();
    expect(await knownUnknownItemsYielding(s2, s2.forensicTimeline, null, alias)).toEqual(expected);
  });

  it("the panel's knownUnknownsForCase returns the items synthesis sees", async () => {
    const s = parityState();
    const reader = { load: () => Promise.resolve(parityState()) } as unknown as CaseStateReader;
    const panelCtx = { opts: { stateStore: reader } } as unknown as PromptBlockContext;
    expect(await knownUnknownsForCase(panelCtx, "parity", undefined, reader)).toEqual(
      knownUnknownItems(s, s.forensicTimeline, null),
    );
  });

  it("a rejecting sliced builder still gives [] (the defensive contract)", async () => {
    vi.resetModules();
    vi.doMock("../../../src/analysis/knownUnknownsYielding.js", () => ({
      buildKnownUnknownItemsYielding: () => Promise.reject(new Error("boom")),
    }));
    const fresh = await import("../../../src/analysis/ai/promptBlocks.js");
    expect(await fresh.knownUnknownItemsYielding(stateWithGaps, [])).toEqual([]);
  });
});
