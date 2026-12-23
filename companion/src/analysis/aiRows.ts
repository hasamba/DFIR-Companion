// #4064: an AI reply never rewrites imported evidence. A row is imported unless it carries the
// `aiExtraction` marker, which only our code writes (stripAiExtractedFrom drops a model's claim of
// it). Rows from before the marker existed therefore count as imported. Two routes could rewrite:
// an AI delta naming a stored row's id (the two filters below), and correlation folding an AI row
// with an imported one (foldGroup).

import type { AiExtraction } from "./aiRowTypes.js";
import type { AnalysisDelta } from "./responseSchema.js";
import { SEVERITY_RANK, type ForensicEvent } from "./stateTypes.js";

export function withAiExtraction(delta: AnalysisDelta, kind: AiExtraction): AnalysisDelta {
  if (!delta.forensicEvents) return delta;
  return { ...delta, forensicEvents: delta.forensicEvents.map((e) => ({ ...e, aiExtraction: kind })) };
}

/**
 * The delta without the events that would update a stored row by id. Only a row the same kind of
 * extraction created may be updated (`updatable`); with none named, no stored row may be.
 */
export function withoutStoredRowUpdates(
  delta: AnalysisDelta,
  timeline: readonly ForensicEvent[],
  updatable?: AiExtraction,
): { delta: AnalysisDelta; refused: number } {
  const events = delta.forensicEvents ?? [];
  // The merge updates the LAST stored row of a duplicated id.
  const byId = new Map(timeline.map((e) => [e.id, e]));
  const kept = events.filter((e) => {
    const stored = byId.get(e.id);
    return !stored || (updatable !== undefined && stored.aiExtraction === updatable);
  });
  if (kept.length === events.length) return { delta, refused: 0 };
  return { delta: { ...delta, forensicEvents: kept }, refused: events.length - kept.length };
}

export interface Fold {
  row: ForensicEvent;
  members: readonly ForensicEvent[];
}

// The screenshot/file and finding links are references to an observation, not the row's content.
function linked(row: ForensicEvent, ai: readonly ForensicEvent[]): ForensicEvent {
  if (ai.length === 0) return row;
  const union = (pick: (e: ForensicEvent) => string[]): string[] => [...new Set([row, ...ai].flatMap(pick))];
  return {
    ...row,
    sourceScreenshots: union((e) => e.sourceScreenshots),
    relatedFindingIds: union((e) => e.relatedFindingIds),
  };
}

// A reading that is more severe, or marked for restricted sharing, is not folded away: folded it
// would be lost (and an Info survivor demoted out of the timeline), so it stays its own row.
const staysApart = (ai: ForensicEvent, host: ForensicEvent): boolean =>
  SEVERITY_RANK[ai.severity] < SEVERITY_RANK[host.severity] || ai.sharingMarking !== undefined;

/**
 * The rows one correlation group becomes. Without both AI and imported members: one merged row, as
 * before. Mixed: the imported members are regrouped and merged among themselves (an AI row never
 * bridges two of them), and each AI row that matches one directly is absorbed with its content left
 * out. The other AI rows merge among themselves.
 */
export function foldGroup(
  group: readonly ForensicEvent[],
  regroup: (events: readonly ForensicEvent[]) => ForensicEvent[][],
  merge: (events: readonly ForensicEvent[]) => ForensicEvent,
): Fold[] {
  const ai = group.filter((e) => e.aiExtraction !== undefined);
  if (ai.length === 0 || ai.length === group.length) return [{ row: merge(group), members: group }];
  const hosts = regroup(group.filter((e) => e.aiExtraction === undefined)).map((members) => ({
    members,
    row: merge(members),
    absorbed: [] as ForensicEvent[],
  }));
  const apart: ForensicEvent[] = [];
  for (const row of ai) {
    const host = hosts.find((h) => !staysApart(row, h.row) && regroup([h.row, row]).length === 1);
    if (host) host.absorbed.push(row);
    else apart.push(row);
  }
  return [
    ...hosts.map((h) => ({ row: linked(h.row, h.absorbed), members: [...h.members, ...h.absorbed] })),
    ...regroup(apart).map((members) => ({ row: merge(members), members })),
  ];
}

/** How many of the delta's events correlation folded into an imported row (#4064), for the log. */
export function foldedIntoImported(
  delta: AnalysisDelta,
  next: { forensicTimeline: readonly ForensicEvent[]; eventAliases?: Readonly<Record<string, string>> },
): number {
  const imported = new Set(next.forensicTimeline.filter((e) => !e.aiExtraction).map((e) => e.id));
  return (delta.forensicEvents ?? []).filter((e) => imported.has(next.eventAliases?.[e.id] ?? "")).length;
}
