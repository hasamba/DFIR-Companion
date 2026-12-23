import type { AnalysisDelta } from "./responseSchema.js";
import type { ForensicEvent, InvestigationState, IOC } from "./stateTypes.js";
import {
  assembleMerge,
  copyTimeline,
  correlateAndSort,
  mergeIocs,
  prepareIncoming,
  upsertForensicEvents,
  type WindowContext,
} from "./stateMerge.js";
import { liftRaises, relayRaises } from "./attackerAddressRaise.js";
import { timelinePasses } from "./timelineChain.js";
import { aiFreeRows, changedNotes, withAiReadingNotes } from "./aiPartnerNote.js";
import { clampOutlierYears } from "./timeYearClamp.js";
import { FIXED_POINT_CLAMP, byIdLastWins, isFixedPoint } from "./incrementalMergeRows.js";
import { mapYielding, yieldToEventLoop } from "./yieldToEventLoop.js";

/**
 * The whole-case merge, giving the event loop a turn between its stages (#2716).
 *
 * On a large case the full-state merge and the index pass after it ran for minutes as one
 * synchronous block: no dashboard request, timer or poller could run until they finished. These are
 * the same steps, in the same order, over the same values — mergeDelta, runTimelineChain and
 * fixedPoints stay the reference and the tests hold these equal to them — with a yield between the
 * chain's passes and between the stages. Each pass still runs whole: the longest single block is now
 * the longest pass, not the sum of them.
 *
 * Yielding never releases the case's state lock (the caller holds it across the await), and every
 * value here is private to the merge until the caller saves it, so a reader that gets in during a
 * yield sees the case as it was stored before the merge, as it could during the store's own awaits.
 */

/** runTimelineChain, with a yield after every pass. */
export async function runTimelineChainYielding(
  forensicTimeline: readonly ForensicEvent[],
  iocs: readonly IOC[],
  at: string,
  clamp: (events: readonly ForensicEvent[]) => ForensicEvent[] = clampOutlierYears,
  metadataCoverage = true,
  distinctBareHosts?: ReadonlySet<string>, // #3250, as runTimelineChain
): Promise<ForensicEvent[]> {
  const passes = timelinePasses(iocs, at, clamp, metadataCoverage, distinctBareHosts);
  const run = async (input: ForensicEvent[], from = 0): Promise<ForensicEvent[]> => {
    let events = input;
    for (const pass of passes.slice(from)) {
      events = pass(events);
      await yieldToEventLoop();
    }
    return events;
  };
  const output = await run(forensicTimeline as ForensicEvent[]);
  const changed = changedNotes(forensicTimeline, output); // #4077, as runTimelineChain
  const rows = changed.size ? aiFreeRows(passes[0](forensicTimeline as ForensicEvent[]), changed) : null;
  return withAiReadingNotes(output, changed, rows && (await run(rows, 1)));
}

/** mergeDelta, step for step, with yields between its stages and the chain's passes. */
export async function mergeDeltaYielding(
  state: InvestigationState,
  incoming: AnalysisDelta,
  ctx: WindowContext,
): Promise<InvestigationState> {
  const delta = prepareIncoming(state, incoming, ctx);
  const { iocs, remapIocRefs, excludedRefsFor } = mergeIocs(state.iocs, delta, ctx, state.iocExcludeRules);
  const lifted = liftRaises(state.forensicTimeline); // #4029: merge own grades, not label raises
  const forensicTimeline = copyTimeline(lifted.events);
  upsertForensicEvents(forensicTimeline, delta, ctx);
  await yieldToEventLoop();
  const chained = await runTimelineChainYielding(
    forensicTimeline,
    iocs,
    ctx.timestamp,
    undefined,
    undefined,
    ctx.distinctBareHosts,
  );
  const { events, absorbedInto } = correlateAndSort(chained, ctx);
  await yieldToEventLoop();
  return assembleMerge(state, delta, ctx, {
    iocs,
    remapIocRefs,
    excludedRefsFor,
    forensicTimeline: relayRaises(events, lifted.marks, absorbedInto),
    absorbedInto,
  });
}

/** fixedPoints, with the chain yielding between passes and the per-row check run in slices. */
export async function fixedPointsYielding(
  values: readonly ForensicEvent[],
  at: string,
  distinctBareHosts?: ReadonlySet<string>,
  budgetMs?: number, // #3964: the incremental merge's slice budget (tests pass 0 or Infinity)
): Promise<boolean[]> {
  const chain = await runTimelineChainYielding(values, [], at, FIXED_POINT_CLAMP, false, distinctBareHosts);
  const chained = byIdLastWins(chain);
  return mapYielding(values, (v) => isFixedPoint(chained, v), budgetMs);
}
