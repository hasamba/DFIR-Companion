// deriveCockpitStory in slices (#3668). On a large case the story held the server's main thread for
// one to four seconds per cockpit open: the tactic mapping, the out-of-scope split, the chronological
// orders, the host/account first-touch walk and the stale count each ran over every staged event in
// one block. Here the same per-event steps run with the slice clock, with a turn between the phases
// and between the stage cards. Each Array.sort stays one block (a sort cannot yield); its decorate
// pass is sliced. The story is the one deriveCockpitStory gives for the same arguments.

import {
  addToTacticGroup,
  assembleStory,
  buildStageFrom,
  createScopeSplit,
  STORY_STAGE_ORDER,
  stageOf,
  staleCheck,
  storySynthesizedAt,
  type CockpitStory,
  type CockpitStoryStage,
  type StorySynthesisMeta,
} from "./cockpitStory.js";
import {
  compareChronological,
  createStoryShapeAccumulator,
  decorateChronological,
  type ChronologicalItem,
} from "./cockpitStoryShape.js";
import type { HostAliasIndex } from "./hostAlias.js";
import type { IrisTactic } from "./mitreTactics.js";
import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import {
  createSliceClock,
  forEachYielding,
  mapYielding,
  SLICE_BUDGET_MS,
  yieldToEventLoop,
} from "./yieldToEventLoop.js";

export async function deriveCockpitStoryYielding(
  state: InvestigationState,
  synthMeta?: StorySynthesisMeta,
  aliasIndex?: HostAliasIndex,
  outOfScope?: ReadonlySet<string>,
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<CockpitStory> {
  const clock = createSliceClock(budgetMs);
  const turn = async (): Promise<void> => {
    if (clock.due()) await yieldToEventLoop();
  };

  // One sliced walk of the timeline does what the sync derive does in three: the staged events and
  // their out-of-scope split, the tactic groups (in timeline order) and the stale count. Every sliced
  // pass pays a clock read per item, so the passes are kept few.
  const split = createScopeSplit(outOfScope, aliasIndex);
  const byTactic = new Map<IrisTactic, ForensicEvent[]>();
  const isStale = staleCheck(storySynthesizedAt(synthMeta));
  let stale = 0;
  await forEachYielding(
    state.forensicTimeline,
    (event) => {
      if (isStale?.(event)) stale++;
      const tactic = stageOf(event);
      if (!tactic) return;
      const item = { event, tactic };
      if (split.add(item)) addToTacticGroup(byTactic, item);
    },
    budgetMs,
  );
  const { kept, leftOut } = split.finish();
  await turn();

  const stages: CockpitStoryStage[] = [];
  for (const tactic of STORY_STAGE_ORDER) {
    const group = byTactic.get(tactic);
    if (!group) continue;
    const ordered = (await sortedYielding(group, budgetMs, turn)).map((item) => item.event);
    stages.push(buildStageFrom(tactic, ordered, state.findings, aliasIndex));
    await turn();
  }

  const shape = createStoryShapeAccumulator(aliasIndex);
  const sorted = await sortedYielding(
    kept.map((item) => item.event),
    budgetMs,
    turn,
  );
  await forEachYielding(sorted, (item) => shape.add(item.event), budgetMs);

  return assembleStory(state, synthMeta, { stages, shape: shape.finish(), staleEventCount: stale, leftOut });
}

// chronological() without its last map: the decorate pass sliced, a turn on both sides of the sort.
async function sortedYielding(
  events: readonly ForensicEvent[],
  budgetMs: number,
  turn: () => Promise<void>,
): Promise<ChronologicalItem[]> {
  const decorated = await mapYielding(events, decorateChronological, budgetMs);
  await turn();
  decorated.sort(compareChronological);
  await turn();
  return decorated;
}
