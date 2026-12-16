// deriveIocSources and deriveIocIndependentTools in slices (#3664): the same per-event accumulators
// as the one-go functions in iocCorroboration.ts, with a turn for the event loop whenever a slice has
// used its budget. Same arguments, same answer. The IOC-risk panel and the playbook derive use these.

import { createIocIndependentAccumulator, createIocSourcesAccumulator } from "./iocCorroboration.js";
import type { ForensicEvent, IOC } from "./stateTypes.js";
import { forEachYielding, SLICE_BUDGET_MS } from "./yieldToEventLoop.js";

export async function deriveIocSourcesYielding(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<Record<string, string[]>> {
  if (iocs.length === 0 || events.length === 0) return {};
  const acc = createIocSourcesAccumulator(iocs);
  await forEachYielding(events, (e, i) => acc.add(e, i), budgetMs);
  return acc.finish();
}

export async function deriveIocIndependentToolsYielding(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<Record<string, number>> {
  const acc = createIocIndependentAccumulator(iocs, events);
  if (!acc) return {};
  await forEachYielding(events, (e, i) => acc.add(e, i), budgetMs);
  return acc.finish();
}

/** The two corroboration maps rankConnectiveIocs and scoreIocs read, each built once, in slices. */
export interface IocCorroboration {
  sources: Record<string, string[]>;
  independent: Record<string, number>;
}

export async function deriveIocCorroborationYielding(
  iocs: readonly IOC[],
  events: readonly ForensicEvent[],
  budgetMs: number = SLICE_BUDGET_MS,
): Promise<IocCorroboration> {
  const sources = await deriveIocSourcesYielding(iocs, events, budgetMs);
  const independent = await deriveIocIndependentToolsYielding(iocs, events, budgetMs);
  return { sources, independent };
}
