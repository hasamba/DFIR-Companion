// Pure logic for the super-timeline: a Timesketch-style complete record of every imported event
// (a copy of the forensic timeline PLUS raw host-triage artifacts routed there exclusively). Bounded
// by a cap; filtered by time/origin/label; never synthesized by AI. I/O lives in superTimelineStore.ts.

import type { ForensicEvent } from "./stateTypes.js";
import { eventMatchesSearch, eventMatchesExclude } from "./searchFilter.js";
import { cleanDescription } from "./correlate.js";
import { logLedgerGroup } from "./logLedgerGroup.js";

export type SuperLabelMap = Record<string, string[]>;

// #2070: a row's labels read in SQL from the case's tag table (same database as the store) instead
// of a map the caller built by loading every tag. Same semantics as a map holding every event tag:
// a row with any event tag takes the tags' labels, every other row keeps its sidecar labels.
// `fallback` builds that map when the table cannot be read yet (tags.json not migrated).
export interface SuperTagTableLabels {
  readonly fromTagTable: true;
  readonly fallback?: () => Promise<SuperLabelMap>;
}
export type SuperLabelSource = SuperLabelMap | SuperTagTableLabels;

export function tagTableLabels(fallback?: () => Promise<SuperLabelMap>): SuperTagTableLabels {
  return fallback ? { fromTagTable: true, fallback } : { fromTagTable: true };
}

// A map's values are arrays, so no event id can make a map pass for the tag-table source.
export function isTagTableLabels(source: SuperLabelSource | undefined): source is SuperTagTableLabels {
  return (source as SuperTagTableLabels | undefined)?.fromTagTable === true;
}

// Pseudo-facet for events with no affected host, so the host filter can control them too (and "None"
// truly empties the timeline) — mirrors the forensic source filter's "(no source)".
export const NO_HOST_FACET = "(no host)";

// Reserved analyst-tag label modelling a TimeSketch-style event star. Stars are tags so they get
// server persistence + tag filtering for free, but they are NOT triage labels: the labelsAvailable
// facet and taggedOnly both ignore this label — the ☆ Starred button (starred=1) is its only filter UI.
export const STARRED_LABEL = "starred";

// Author prefix of every tag the automatic content tagger writes (`tagger:<ruleId>`). Defined
// beside STARRED_LABEL because the raw record must tell an analyst tag from a tagger tag (#958:
// only analyst tags exempt a row from the cap) without importing the tagger, which sits above it.
export const TAGGER_AUTHOR_PREFIX = "tagger:";

export interface SuperSort {
  column: string;
  dir: "asc" | "desc";
}

export const SUPER_SORT_MAX_ROWS = 1_000_000;

/** A column export that the store changed under: the file would mix two versions (#4389). */
export class SuperTimelineChangedError extends Error {
  constructor() {
    super("the super-timeline changed during the export; download it again");
  }
}

export interface SuperQuery {
  from?: string; // ISO lower bound (inclusive)
  to?: string; // ISO upper bound (inclusive)
  origins?: string[]; // keep only these origins (empty/undefined = all)
  exclude?: string[]; // drop these origins (the dashboard's unchecked boxes) — so unchecking ALL yields 0
  excludeHosts?: string[]; // drop these hosts (the dashboard's unchecked host boxes); use NO_HOST_FACET for undated-host rows
  labels?: string[]; // keep only events carrying at least one of these labels
  excludeLabels?: string[]; // drop events carrying ANY of these labels (#2487: "Hide collector calls")
  taggedOnly?: boolean; // keep only events carrying at least one tag/label (any)
  starred?: boolean; // keep only events carrying the reserved "starred" label (ANDed with the rest)
  search?: string; // free-text search (dashboard's main filter bar), same fields as the forensic timeline
  excludeText?: string[]; // hide events matching ANY of these terms (dashboard's main filter "Exclude" chips)
  offset?: number;
  limit?: number;
  // Text filters only: stop counting once the page is full and the count passes this, and report
  // the total as a floor (#2069). The dashboard route passes it; internal callers (Jev review/build
  // window, viewSummary) must not — they page or disclose truncation by the exact total.
  countCeiling?: number;
  // #4389: order by one column (analysis/timelineColumns.ts). Absent = time order. The AI reads never
  // pass it. Above `sortCap` matching rows the answer stays in time order with `sortRefused`.
  sort?: SuperSort;
  sortCap?: number;
  // The store version the previous sorted page was read at. A change answers `sortStale`, no rows.
  version?: string;
  // The client's abort signal (#3551): a text search stops between worker pages once it fires. Not
  // part of the question — the answer for a caller that stays is unchanged.
  signal?: AbortSignal;
}

export interface SuperQueryResult {
  events: ForensicEvent[];
  total: number; // full match count before pagination (a floor when totalIsLowerBound)
  totalIsLowerBound?: boolean; // set only when a countCeiling stopped the count early
  sortRefused?: boolean; // #4389: too many matching rows to sort by a column
  version?: string; // the store's content version the rows were read at
  sortStale?: boolean; // the sorted page's version is gone: start again at page 1
  origins: string[]; // distinct origins across the matched set (facet, sorted)
  hosts: string[]; // distinct hosts across the time window (facet, sorted; incl. NO_HOST_FACET)
  labelsAvailable: string[]; // distinct labels across the matched set (facet, sorted)
}

// The origin facet: the specific artifact when known, else the first tool in `sources`, else "Unknown".
export function superOriginOf(event: ForensicEvent): string {
  return event.artifactName || event.sources?.[0] || "Unknown";
}

// The host facet: the affected asset, or the "(no host)" pseudo-facet when the event has none.
export function superHostOf(event: ForensicEvent): string {
  return event.asset || NO_HOST_FACET;
}

// Append incoming events, dropping any whose id already exists (a re-import of the same rows must not
// double the super-timeline). Preserves order: existing first, then genuinely-new incoming.
export function dedupeAppend(existing: ForensicEvent[], incoming: ForensicEvent[]): ForensicEvent[] {
  const seenIds = new Set(existing.map((e) => e.id));
  // Also dedup by content key (timestamp + cleanDescription) so a re-import of the same file —
  // which mints brand-new event ids from the new sequence prefix — doesn't double the super-
  // timeline. The correlate step 0 exact-dedup uses the same key, but it only runs inside
  // mergeDelta over the CURRENT forensic timeline, and Info events have already been demoted OUT
  // of the forensic timeline by the previous import's .then() handler. So the second import's
  // correlate has nothing to dedup against and the duplicate (new id, identical content) passed
  // through. The super-timeline is the durable superset that retains Info events, so deduping
  // here closes the gap (#26).
  //
  // The HOST is part of the key, exactly as in correlate step 0 (#345): a fleet-wide sweep reports
  // identical text at the identical second on every machine it touches, and those are as many
  // observations as there are machines. Key on time+text alone and a 200-host sweep collapses to
  // one row here — silently deleting the lateral-movement picture. A re-import always carries the
  // same asset, so the dedup this exists for is unaffected.
  //
  // (#2140) sourceRecordId discriminates distinct records: it names one physical log record, so
  // rows that share time, text and host but carry different record ids are distinct observations.
  // A re-import carries the same record ids, so #26 still holds. A record-id'd row also matches an
  // EXISTING row under the base key (one stored without a record id, or before #2140) — never a row
  // earlier in the same batch. Mirrors superContentKey in caseSqliteWorkerSuperKey.ts.
  const baseKey = (e: ForensicEvent): string =>
    `${e.timestamp} ${cleanDescription(e.description)} ${superHostOf(e)}`;
  const recordId = (e: ForensicEvent): string =>
    typeof e.sourceRecordId === "string" ? e.sourceRecordId.trim() : "";
  // (#3294) A log importer's record-ledger group keys apart the same way, and folds into an existing
  // row stored with neither a record id nor a group (an import made before duplicate tracking).
  const logGroup = (e: ForensicEvent): string => logLedgerGroup(e.sourceRecords?.group) ?? "";
  const contentKey = (e: ForensicEvent): string => {
    const rec = recordId(e);
    const group = logGroup(e);
    return (rec ? `${baseKey(e)}\u001frec:${rec}` : baseKey(e)) + (group ? `\u001flog:${group}` : "");
  };
  const seenContent = new Set(existing.map(contentKey));
  const existingBase = new Set(existing.map(baseKey));
  const existingBare = new Set(existing.filter((e) => !recordId(e) && !logGroup(e)).map(baseKey));
  const fresh = incoming.filter((e) => {
    if (seenIds.has(e.id)) return false;
    const ck = contentKey(e);
    if (seenContent.has(ck)) return false;
    if (recordId(e) && existingBase.has(baseKey(e))) return false;
    if (logGroup(e) && existingBare.has(baseKey(e))) return false;
    seenContent.add(ck);
    return true;
  });
  return [...existing, ...fresh];
}

// Bound the store: keep the last `max` events APPENDED, whatever their event time — the rule the
// SQLite store applies (#932 item 12). Keeping the newest by timestamp made an undated row the
// first to go; ranking undated rows newest would let them pin the cap. No-op when under the cap.
// `max <= 0` keeps nothing (`slice(-0)` would keep everything).
export function capEvents(events: ForensicEvent[], max: number): ForensicEvent[] {
  if (max <= 0) return [];
  if (events.length <= max) return events;
  return events.slice(-max);
}

// Filter + paginate + facet. Undated events are kept under a time filter (can't be proven out of range).
export function querySuper(
  events: ForensicEvent[],
  labelMap: SuperLabelMap,
  q: SuperQuery,
): SuperQueryResult {
  const fromMs = q.from ? Date.parse(q.from) : NaN;
  const toMs = q.to ? Date.parse(q.to) : NaN;
  const originSet = q.origins && q.origins.length ? new Set(q.origins) : null;
  const excludeSet = q.exclude && q.exclude.length ? new Set(q.exclude) : null;
  const excludeHostSet = q.excludeHosts && q.excludeHosts.length ? new Set(q.excludeHosts) : null;
  const labelSet = q.labels && q.labels.length ? new Set(q.labels) : null;

  const inTime = (e: ForensicEvent): boolean => {
    const t = Date.parse(e.timestamp);
    if (Number.isNaN(t)) return true; // undated kept — can't be proven out of range
    if (!Number.isNaN(fromMs) && t < fromMs) return false;
    if (!Number.isNaN(toMs) && t > toMs) return false;
    return true;
  };

  // Facets (the checklist options) reflect the whole TIME window, INDEPENDENT of the current
  // origin/label selection — so unchecking an origin only filters the results, it never removes the
  // option from the checklist (you can always re-check it). Only the time window changes what's
  // available. Computing facets off the origin/label-filtered set was the bug: filtering to one origin
  // collapsed the list to just that origin.
  const inWindow = events.filter(inTime);
  const origins = [...new Set(inWindow.map(superOriginOf))].sort();
  const hosts = [...new Set(inWindow.map(superHostOf))].sort();
  const labelsAvailable = [...new Set(inWindow.flatMap((e) => labelMap[e.id] ?? []))]
    .filter((l) => l !== STARRED_LABEL)
    .sort();

  // Results apply the origin + host + label filters on top of the time window.
  const matched = inWindow.filter((e) => {
    const origin = superOriginOf(e);
    const evLabels = labelMap[e.id] ?? [];
    if (originSet && !originSet.has(origin)) return false;
    if (excludeSet && excludeSet.has(origin)) return false; // unchecked in the dashboard → hidden
    if (excludeHostSet && excludeHostSet.has(superHostOf(e))) return false; // unchecked host → hidden
    if (labelSet && !evLabels.some((l) => labelSet.has(l))) return false;
    // "Tagged only": keep only events carrying at least one REAL triage tag (the reserved starred
    // pseudo-tag doesn't count — starring is not triage labelling).
    if (q.taggedOnly && !evLabels.some((l) => l !== STARRED_LABEL)) return false;
    // "Starred only" (the ☆ button): ANDed with every other filter — deliberately NOT folded into
    // the OR-model labels= param, so "tag exfil AND starred" behaves as an analyst expects.
    if (q.starred && !evLabels.includes(STARRED_LABEL)) return false;
    // Main dashboard filter bar (search + exclude terms) — same matching as the forensic timeline,
    // so scoping the case narrows the super-timeline too instead of only the forensic view.
    if (q.search && !eventMatchesSearch(e, q.search)) return false;
    if (q.excludeText && q.excludeText.length && eventMatchesExclude(e, q.excludeText)) return false;
    return true;
  });

  // Undated rows sort last, as in the SQLite store; Date.parse("") is NaN and would sort them nowhere.
  const ms = (e: ForensicEvent): number => {
    const t = Date.parse(e.timestamp);
    return Number.isNaN(t) ? Number.MAX_SAFE_INTEGER : t;
  };
  const sorted = [...matched].sort((a, b) => ms(a) - ms(b));

  const offset = Math.max(0, Math.floor(q.offset ?? 0));
  const limit = q.limit != null ? Math.max(0, Math.floor(q.limit)) : sorted.length;
  const page = sorted.slice(offset, offset + limit);

  return { events: page, total: matched.length, origins, hosts, labelsAvailable };
}
