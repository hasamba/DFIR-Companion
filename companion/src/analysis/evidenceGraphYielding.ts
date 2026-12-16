// buildEvidenceGraph in slices (#3667). On a large case the evidence graph held the server's main
// thread for seconds in one block, on the evidence-graph panel GET and in the playbook derive (the
// Lateral Movement collect directives read it). Here the same passes, over the same builder, run one at
// a time, and each pass hands the event loop a turn whenever a slice has used its budget. The graph is
// the one buildEvidenceGraph gives for the same state and window.
//
// Residual: the directed-hop derivation (lateralDirection.ts) still runs in one go at the start of its
// pass.

import type { TimeWindow } from "./assetGraph.js";
import type { EvidenceGraph } from "./evidenceGraph.js";
import { createEvidenceGraphBuilder } from "./evidenceGraphBuild.js";
import type { InvestigationState } from "./stateTypes.js";
import { SLICE_BUDGET_MS, forEachYielding, yieldToEventLoop } from "./yieldToEventLoop.js";

export async function buildEvidenceGraphYielding(
  state: InvestigationState,
  window?: TimeWindow,
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<EvidenceGraph> {
  const builder = createEvidenceGraphBuilder(state, window);
  for (const pass of builder.passes) {
    await forEachYielding(pass.items(), (item) => pass.step(item), budgetMs);
    await yieldToEventLoop();
  }
  return builder.finish();
}
