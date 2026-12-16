// derivePlaybookTasks in slices (#3664). On a large case the derive held the server's main thread
// for ~12 s in one block: the host ranking (an alias-resolved asset graph, the IOC corroboration
// maps and a per-event entity pass) and the known-unknown collect directives, whose C2 branch built a
// second, RAW asset graph and the same corroboration maps again.
//
// The Lateral Movement directives read the evidence graph (#3667): when they can be asked for, it is
// built here first, in slices, and handed to them.
//
// Here the corroboration maps are built once, the graphs and every per-event pass hand the event loop
// a turn whenever a slice has used its budget, the directives for the uncovered phases are filled in
// with a turn between phases, and the rest is derivePlaybookTasks itself, given what was computed. The
// seeds are the ones derivePlaybookTasks gives for the same state and options.

import { buildAssetGraphYielding } from "./assetGraphYielding.js";
import { buildEvidenceGraphYielding } from "./evidenceGraphYielding.js";
import { rankHostsYielding } from "./hostRankingYielding.js";
import { deriveIocCorroborationYielding } from "./iocCorroborationYielding.js";
import { uncoveredCoreTactics, type ConnectiveInputs } from "./knownUnknowns.js";
import { tacticForTechniques, type IrisTactic } from "./mitreTactics.js";
import { derivePlaybookTasks, memoDirectives, type DeriveOptions, type DerivedTaskSeed } from "./playbook.js";
import type { InvestigationState } from "./stateTypes.js";
import { SLICE_BUDGET_MS, yieldToEventLoop } from "./yieldToEventLoop.js";

const C2: IrisTactic = "Command and Control";
const LATERAL: IrisTactic = "Lateral Movement";

export async function derivePlaybookTasksYielding(
  state: InvestigationState,
  opts: DeriveOptions = {},
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<DerivedTaskSeed[]> {
  const { aliasIndex } = opts;
  const corroboration = await deriveIocCorroborationYielding(state.iocs, state.forensicTimeline, budgetMs);
  const graph = await buildAssetGraphYielding(state, undefined, aliasIndex, budgetMs);
  const { topHosts } = await rankHostsYielding(state, { aliasIndex }, { graph, corroboration }, budgetMs);

  const uncovered = uncoveredCoreTactics(state);
  const connective = mayAskFor(C2, state, opts, uncovered)
    ? await connectiveInputs(state, aliasIndex ? undefined : graph, corroboration, budgetMs)
    : undefined;
  const evidenceGraph = mayAskFor(LATERAL, state, opts, uncovered)
    ? await buildEvidenceGraphYielding(state, undefined, budgetMs)
    : undefined;
  const directivesFor = memoDirectives(state, topHosts, aliasIndex, { connective, evidenceGraph });
  for (const tactic of uncovered) {
    directivesFor(tactic);
    await yieldToEventLoop();
  }
  return derivePlaybookTasks(state, opts, { topHosts, directivesFor });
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

// Whether the derive can ask for one tactic's directives: an uncovered phase, or a Critical/High
// finding whose deterministic fallback card (no AI task, templates off) reads its tactic's directives —
// the same conditions derivePlaybookTasks applies. This only decides whether the input that tactic
// reads (C2: the raw graph; Lateral Movement: the evidence graph) is built ahead: a request without it
// still gets the same answer, built in one go.
function mayAskFor(
  tactic: IrisTactic,
  state: InvestigationState,
  opts: DeriveOptions,
  uncovered: readonly IrisTactic[],
): boolean {
  if (uncovered.includes(tactic)) return true;
  if (opts.useTemplates) return false;
  return (state.findings ?? []).some(
    (f) =>
      f.status !== "dismissed" &&
      (f.severity === "Critical" || f.severity === "High") &&
      !opts.findingTasks?.[f.id] &&
      tacticForTechniques(f.mitreTechniques ?? [], f.description ?? "") === tactic,
  );
}
