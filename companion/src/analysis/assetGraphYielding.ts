// buildAssetGraph in slices (#3664): the same accumulator, fed one event at a time, with a turn for
// the event loop whenever a slice has used its budget. On a large case the one-go build held the
// server's main thread for seconds while the asset-graph panel and the playbook opened. The graph is
// the one buildAssetGraph gives for the same arguments; only the panel and playbook paths use this.

import { createAssetGraphAccumulator, type AssetGraph, type TimeWindow } from "./assetGraph.js";
import type { HostAliasIndex } from "./hostAlias.js";
import type { InvestigationState } from "./stateTypes.js";
import { forEachYielding, SLICE_BUDGET_MS } from "./yieldToEventLoop.js";

export async function buildAssetGraphYielding(
  state: InvestigationState,
  window?: TimeWindow,
  aliasIndex?: HostAliasIndex,
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<AssetGraph> {
  const acc = createAssetGraphAccumulator(state, window, aliasIndex);
  await forEachYielding(acc.timeline, (e) => acc.add(e), budgetMs);
  return acc.finish();
}
