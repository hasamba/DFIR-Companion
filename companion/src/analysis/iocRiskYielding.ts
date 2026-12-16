// scoreIocsFromState in slices (#3664). On a large case the IOC-risk panel's scoring held the
// server's main thread for seconds in one block: the case's host names, the corroboration maps and
// the per-IOC severity ranks are each a pass over every forensic event, and grading an IOC can search
// every behavioral event's text. Here each pass hands the event loop a turn whenever a slice has used
// its budget, through the same per-event steps the one-go functions use, and each IOC is graded by
// scoreIocs' own per-IOC scorer, a slice at a time. Same answer as scoreIocsFromState; only the
// IOC-risk panel uses this (reports and synthesis keep the one-go form).

import { deriveIocCorroborationYielding } from "./iocCorroborationYielding.js";
import { createIocSeverityRankIndex } from "./iocProvenance.js";
import {
  addCaseHostName,
  createIocScorer,
  scoreIocsFromStateContext,
  type IocRisk,
  type ScoreIocsFromStateOptions,
} from "./iocRiskScore.js";
import type { ForensicEvent, InvestigationState, IOC } from "./stateTypes.js";
import { forEachYielding, SLICE_BUDGET_MS } from "./yieldToEventLoop.js";

export async function scoreIocsFromStateYielding(
  state: InvestigationState,
  opts: ScoreIocsFromStateOptions = {},
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<Record<string, IocRisk>> {
  const events = state.forensicTimeline;
  const hostNames = new Set<string>();
  await forEachYielding(events, (e) => addCaseHostName(hostNames, e), budgetMs);
  const { sources, independent } = await deriveIocCorroborationYielding(state.iocs, events, budgetMs);
  const sevRank = await deriveIocSeverityRankYielding(state.iocs, events, budgetMs);
  const score = createIocScorer(events, scoreIocsFromStateContext(hostNames, opts), {
    sources,
    independent,
    sevRank,
  });
  // The per-IOC grading reads the behavioral index (a substring search per IOC), so it is sliced too.
  const out: Record<string, IocRisk> = {};
  await forEachYielding(state.iocs, (ioc) => (out[ioc.id] = score(ioc)), budgetMs);
  return out;
}

/** deriveIocSeverityRank in slices: the same incremental index, fed one event at a time. */
export async function deriveIocSeverityRankYielding(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<Record<string, number>> {
  const index = createIocSeverityRankIndex(iocs);
  await forEachYielding(events, (e) => index.add([e]), budgetMs);
  return index.finish();
}
