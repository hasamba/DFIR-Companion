// The query string of the super-timeline page and its column CSV (#4389): one reading for both.
import type { Request } from "express";
import type { SuperLabelMap, SuperQuery, SuperSort } from "../analysis/superTimeline.js";
import type { TagsStore } from "../analysis/tags.js";
import { timelineColumn } from "../analysis/timelineColumns.js";

const list = (v: unknown): string[] =>
  String(v ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

const text = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);

const flag = (v: unknown): boolean => v === "1" || v === "true";

/** The filters, without paging or sort. */
export function superFilterParams(query: Request["query"]): SuperQuery {
  return {
    from: text(query.from),
    to: text(query.to),
    origins: list(query.origins),
    exclude: list(query.exclude),
    excludeHosts: list(query.excludeHosts),
    labels: list(query.labels),
    excludeLabels: list(query.excludeLabels),
    taggedOnly: flag(query.tagged),
    starred: flag(query.starred),
    search: typeof query.q === "string" ? query.q : undefined,
    excludeText: list(query.excludeText),
  };
}

/** The asked sort, undefined for none, null for a column that does not exist. */
export function superSortParam(query: Request["query"]): SuperSort | undefined | null {
  const column = text(query.sort);
  if (!column) return undefined;
  if (!timelineColumn(column)) return null;
  return { column, dir: query.dir === "desc" ? "desc" : "asc" };
}

// The pre-#2070 label map, { eventId: labels[] } over every event tag: now only the fallback for a
// case whose tag table cannot answer yet (tags.json not migrated).
export async function eventTagLabelMap(
  tagsStore: Pick<TagsStore, "load">,
  caseId: string,
): Promise<SuperLabelMap> {
  const map: SuperLabelMap = {};
  for (const t of await tagsStore.load(caseId)) {
    if (t.targetType === "event") (map[t.targetId] ??= []).push(t.label);
  }
  return map;
}
