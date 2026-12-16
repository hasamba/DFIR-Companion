// buildKnownUnknownItems in slices (#3666). On a large case the Known Unknowns panel held the server's
// main thread for ~16 s in one block: the host ranking (an asset graph, the IOC corroboration maps and
// a per-event entity pass) and the collect directives, whose C2 branch built a second, raw asset graph
// and the same corroboration maps again.
//
// Here the corroboration maps are built once, the graph and every per-event pass hand the event loop a
// turn whenever a slice has used its budget, the directives the build will ask for are filled in with a
// turn between tactics, and the rest is buildKnownUnknownItems itself, given what was computed. The
// Lateral Movement directives read the evidence graph: when the build asks for them it is built first,
// in slices (#3667). The items are the ones buildKnownUnknownItems gives for the same state, events
// and options. Only the panel GET uses this; synthesis and the report keep the one-go function.

import { buildAssetGraphYielding } from "./assetGraphYielding.js";
import { buildEvidenceGraphYielding } from "./evidenceGraphYielding.js";
import { rankHostsYielding } from "./hostRankingYielding.js";
import { deriveIocCorroborationYielding } from "./iocCorroborationYielding.js";
import {
  buildKnownUnknownItems,
  directiveTactics,
  memoTacticDirectives,
  type ConnectiveInputs,
  type KnownUnknownItem,
  type KnownUnknownsOptions,
} from "./knownUnknowns.js";
import type { IrisTactic } from "./mitreTactics.js";
import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import { SLICE_BUDGET_MS, yieldToEventLoop } from "./yieldToEventLoop.js";

const C2: IrisTactic = "Command and Control";
const LATERAL: IrisTactic = "Lateral Movement";

export async function buildKnownUnknownItemsYielding(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  opts: KnownUnknownsOptions = {},
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<KnownUnknownItem[]> {
  const { aliasIndex } = opts;
  const corroboration = await deriveIocCorroborationYielding(state.iocs, state.forensicTimeline, budgetMs);
  const graph = await buildAssetGraphYielding(state, undefined, aliasIndex, budgetMs);
  const { topHosts } = await rankHostsYielding(state, { aliasIndex }, { graph, corroboration }, budgetMs);

  const tactics = directiveTactics(state, scopedEvents, opts);
  const connective = tactics.includes(C2)
    ? await connectiveInputs(state, aliasIndex ? undefined : graph, corroboration, budgetMs)
    : undefined;
  const evidenceGraph = tactics.includes(LATERAL)
    ? await buildEvidenceGraphYielding(state, undefined, budgetMs)
    : undefined;
  const directivesFor = memoTacticDirectives(state, scopedEvents, topHosts, aliasIndex, {
    connective,
    evidenceGraph,
  });
  for (const tactic of tactics) {
    directivesFor(tactic);
    await yieldToEventLoop();
  }
  return buildKnownUnknownItems(state, scopedEvents, opts, { topHosts, directivesFor });
}

// The C2 directives read the raw graph. Without an alias index the ranking's graph IS the raw graph
// (same state, same arguments), so it is reused; with one, the raw graph is built here, in slices.
async function connectiveInputs(
  state: InvestigationState,
  rawGraph: ConnectiveInputs["graph"] | undefined,
  corroboration: Pick<ConnectiveInputs, "sources" | "independent">,
  budgetMs: number,
): Promise<ConnectiveInputs> {
  const graph = rawGraph ?? (await buildAssetGraphYielding(state, undefined, undefined, budgetMs));
  return { graph, sources: corroboration.sources, independent: corroboration.independent };
}
