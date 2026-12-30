// The row-by-row predicate of a super-timeline question, for the paths that read payloads instead of
// answering from SQL: the text search (superTimelineStore.ts) and the column CSV (#4389). Moved out
// of the store so both use one set of rules.
import { eventMatchesExclude, eventMatchesSearch } from "./searchFilter.js";
import type { ForensicEvent } from "./stateTypes.js";
import {
  STARRED_LABEL,
  superHostOf,
  superOriginOf,
  type SuperLabelMap,
  type SuperQuery,
} from "./superTimeline.js";

export interface SuperScannedRow {
  event: ForensicEvent;
  labels: string[];
  tagLabels?: string[]; // the row's event-tag labels, when the scan was asked for them (#2070)
}

const setOf = (values: readonly string[] | undefined): Set<string> | null =>
  values?.length ? new Set(values) : null;

/** A predicate over scanned rows. `labelMap` is absent when the rows carry their own tag labels. */
export function superRowMatcher(
  q: SuperQuery,
  labelMap: SuperLabelMap | undefined,
): (row: SuperScannedRow) => boolean {
  const originSet = setOf(q.origins);
  const excludeSet = setOf(q.exclude);
  const excludeHostSet = setOf(q.excludeHosts);
  const labelSet = setOf(q.labels);
  const hiddenLabels = setOf(q.excludeLabels);
  return ({ event, labels: stored, tagLabels }) => {
    // An event tag wins over the sidecar, as an id in a map does.
    const labels = tagLabels?.length ? tagLabels : (labelMap?.[event.id] ?? stored);
    const origin = superOriginOf(event);
    if (originSet && !originSet.has(origin)) return false;
    if (excludeSet?.has(origin)) return false;
    if (excludeHostSet?.has(superHostOf(event))) return false;
    if (labelSet && !labels.some((label) => labelSet.has(label))) return false;
    if (hiddenLabels && labels.some((label) => hiddenLabels.has(label))) return false;
    if (q.taggedOnly && !labels.some((label) => label !== STARRED_LABEL)) return false;
    if (q.starred && !labels.includes(STARRED_LABEL)) return false;
    if (q.search && !eventMatchesSearch(event, q.search)) return false;
    return !q.excludeText?.length || !eventMatchesExclude(event, q.excludeText);
  };
}
