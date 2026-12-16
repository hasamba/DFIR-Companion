// rankHosts in slices (#3664): the asset graph, the two corroboration maps and the per-event entity
// pass each hand the event loop a turn whenever a slice has used its budget. It runs the very steps
// rankHosts runs (createHostRankAccumulator), so the ranking is the one rankHosts gives.

import type { AssetGraph } from "./assetGraph.js";
import { buildAssetGraphYielding } from "./assetGraphYielding.js";
import {
  createHostRankAccumulator,
  type HostRankCorroboration,
  type HostRankingResult,
  type RankHostsOptions,
} from "./hostRanking.js";
import { deriveIocCorroborationYielding } from "./iocCorroborationYielding.js";
import type { InvestigationState } from "./stateTypes.js";
import { forEachYielding, SLICE_BUDGET_MS } from "./yieldToEventLoop.js";

/** Work a caller has already done over the same state; each is built here when absent. */
export interface RankHostsPrebuilt {
  /** buildAssetGraph(state, undefined, opts.aliasIndex) — the ALIAS-RESOLVED graph, never a raw one. */
  graph?: AssetGraph;
  /** deriveIocSources / deriveIocIndependentTools over (state.iocs, state.forensicTimeline). */
  corroboration?: HostRankCorroboration;
}

export async function rankHostsYielding(
  state: InvestigationState,
  opts: RankHostsOptions = {},
  prebuilt: RankHostsPrebuilt = {},
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<HostRankingResult> {
  const graph =
    prebuilt.graph ?? (await buildAssetGraphYielding(state, undefined, opts.aliasIndex, budgetMs));
  const corroboration =
    prebuilt.corroboration ??
    (await deriveIocCorroborationYielding(state.iocs, state.forensicTimeline, budgetMs));
  const acc = createHostRankAccumulator(state, graph, opts, corroboration);
  await forEachYielding(state.forensicTimeline, (e) => acc.add(e), budgetMs);
  return acc.finish();
}
