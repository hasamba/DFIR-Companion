import { describe, it, expect } from "vitest";
import { buildAssetGraph } from "../../src/analysis/assetGraph.js";
import { buildAssetGraphYielding } from "../../src/analysis/assetGraphYielding.js";
import { countTurns, parityAliasIndex, parityState } from "./fixtures/yieldingParityFixture.js";

// #3664: the sliced asset graph must be the one-go graph, for every argument shape.
describe("buildAssetGraphYielding (#3664)", () => {
  const window = { from: "2026-01-05T09:00:00Z", until: "2026-01-05T14:30:00Z" };

  it.each([
    ["no window, no alias index", undefined, false],
    ["a window", window, false],
    ["an alias index", undefined, true],
    ["a window and an alias index", window, true],
  ])("equals buildAssetGraph with %s", async (_label, w, aliased) => {
    const state = parityState();
    const alias = aliased ? parityAliasIndex() : undefined;
    const expected = buildAssetGraph(parityState(), w, aliased ? parityAliasIndex() : undefined);
    expect(expected.assets.length).toBeGreaterThan(3); // the fixture is not inert
    expect(expected.edges.length).toBeGreaterThan(3);
    expect(await buildAssetGraphYielding(state, w, alias, 0)).toEqual(expected);
  });

  it("does not modify the state it reads", async () => {
    const state = parityState();
    const before = structuredClone(state);
    await buildAssetGraphYielding(state, undefined, parityAliasIndex(), 0);
    expect(state).toEqual(before);
  });

  it("hands the event loop turns while it works, and none when the build is one slice", async () => {
    const sliced = await countTurns(() => buildAssetGraphYielding(parityState(), undefined, undefined, 0));
    expect(sliced.turns).toBeGreaterThan(10);
    const oneGo = await countTurns(() =>
      buildAssetGraphYielding(parityState(20), undefined, undefined, 60_000),
    );
    expect(oneGo.turns).toBe(0);
  });
});
