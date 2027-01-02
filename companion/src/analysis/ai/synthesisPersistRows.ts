import { canonicalJson } from "../cloudRecordIdentity.js";
import { purgeExcluded } from "../iocExclude.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";

/**
 * The three-way rule for forensic rows the snapshot already held (#3205), used by the synthesis write.
 *
 * Synthesis works on a snapshot taken BEFORE a seconds-long model call, and the state lock is not held
 * while the model thinks. A demote, a Sigma regrade or an import settle can delete or rewrite snapshot
 * rows meanwhile. Keeping synthesis's copy of every snapshot row would resurrect a demoted row with
 * its stale grade, back in the AI-visible forensic timeline. So each snapshot row is judged by
 * comparing the snapshot (`loaded`) with the store now (`latest`):
 *
 * - unchanged in the store → synthesis's copy is kept (its correlation merge, build-time cap, links);
 * - rewritten in the store → the store's copy wins, keeping only this run's finding links;
 * - gone from the store → dropped, unless an import newly folded it (the fold path handles that).
 *
 * A row synthesis absorbed into a survivor that another writer then rewrote or removed comes back
 * as the store's copy, and that fold is undone, so no live row is lost. The next run re-correlates.
 * The same holds from the other end: when a row synthesis absorbed was itself rewritten or removed,
 * the merged survivor is stale, so the survivor takes the store's copy and every fold into it this
 * run made is undone (the rewritten row comes back with its new grade; a removed one stays gone).
 */

export interface ReconciledSnapshotRows {
  /** `next`'s forensic timeline with the three-way rule applied. */
  readonly forensicTimeline: ForensicEvent[];
  /** Store copies of rows whose fold this run made was undone; not yet in `forensicTimeline`. */
  readonly restored: ForensicEvent[];
  /** Ids whose fold this run recorded must be removed from the lineage. */
  readonly undoneFolds: ReadonlySet<string>;
}

/** First copy per id wins (a duplicate id keeps the first row, as the store reads it). */
function firstById(rows: readonly ForensicEvent[]): Map<string, ForensicEvent> {
  const out = new Map<string, ForensicEvent>();
  for (const row of rows) if (!out.has(row.id)) out.set(row.id, row);
  return out;
}

function aliasMap(state: InvestigationState): Map<string, string> {
  return new Map(Object.entries(state.eventAliases ?? {}));
}

/** Both copies come from `stateStore.load`, so plain JSON usually matches; key order is the fallback. */
function sameRow(a: ForensicEvent, b: ForensicEvent): boolean {
  return JSON.stringify(a) === JSON.stringify(b) || canonicalJson(a) === canonicalJson(b);
}

/** Pure. See the module comment for the rule. */
export function reconcileSnapshotRows(
  loaded: InvestigationState,
  next: InvestigationState,
  latest: InvestigationState,
): ReconciledSnapshotRows {
  const loadedById = firstById(loaded.forensicTimeline);
  const latestById = firstById(latest.forensicTimeline);
  const loadedAliases = aliasMap(loaded);
  const latestAliases = aliasMap(latest);
  const newlyFolded = (id: string): boolean => {
    const to = latestAliases.get(id);
    return to !== undefined && to !== loadedAliases.get(id);
  };

  // Survivors of a fold this run made whose absorbed row another writer rewrote or removed: the merged
  // survivor carries the stale row, so the survivor is treated as rewritten and its folds are undone.
  const staleSurvivors = new Set<string>();
  for (const [from, to] of aliasMap(next)) {
    const before = loadedById.get(from);
    if (loadedAliases.get(from) === to || !before) continue;
    const now = latestById.get(from);
    if (now ? !sameRow(now, before) : !newlyFolded(from)) staleSurvivors.add(to);
  }

  // Snapshot ids another writer rewrote or removed: synthesis's copy of these is not saved.
  const displaced = new Set<string>();
  const forensicTimeline: ForensicEvent[] = [];
  for (const row of next.forensicTimeline) {
    const before = loadedById.get(row.id);
    const now = latestById.get(row.id);
    if (!before) forensicTimeline.push(row);
    else if (!now) {
      if (newlyFolded(row.id)) forensicTimeline.push(row);
      else displaced.add(row.id);
    } else if (sameRow(now, before) && !staleSurvivors.has(row.id)) forensicTimeline.push(row);
    else {
      displaced.add(row.id);
      forensicTimeline.push({ ...now, relatedFindingIds: row.relatedFindingIds });
    }
  }

  const kept = new Set(forensicTimeline.map((e) => e.id));
  const restored: ForensicEvent[] = [];
  const undoneFolds = new Set<string>();
  for (const [from, to] of aliasMap(next)) {
    if (loadedAliases.get(from) === to || !displaced.has(to)) continue;
    const storeCopy = latestById.get(from);
    if (!storeCopy || kept.has(from)) continue;
    restored.push(storeCopy);
    kept.add(from);
    undoneFolds.add(from);
  }
  return { forensicTimeline, restored, undoneFolds };
}

/** `aliases` without the given ids; absent when nothing is left. */
export function withoutUndoneFolds(
  aliases: InvestigationState["eventAliases"],
  undone: ReadonlySet<string>,
): InvestigationState["eventAliases"] {
  if (!aliases || undone.size === 0) return aliases;
  const left = Object.entries(aliases).filter(([from]) => !undone.has(from));
  if (left.length === 0) return undefined;
  const out: Record<string, string> = {};
  // defineProperty, not assignment: an id spelled "__proto__" must stay data (as eventAliases.ts).
  for (const [from, to] of left)
    Object.defineProperty(out, from, { value: to, enumerable: true, writable: true });
  return out;
}

/**
 * The same rule for IOCs and the analyst's exclude rules. An IOC the snapshot held and the store no
 * longer does was removed while the model was thinking: this run's copy of it is not saved, and no
 * finding keeps citing it. The store's exclude rules are the ones in force (no run writes rules), and
 * they judge what this run found too.
 */
export function keepIocRemovals(
  loaded: InvestigationState,
  latest: InvestigationState,
  merged: InvestigationState,
): InvestigationState {
  const now = new Set(latest.iocs.map((i) => i.value.toLowerCase()));
  const gone = new Set(loaded.iocs.map((i) => i.value.toLowerCase()).filter((v) => !now.has(v)));
  const { state: ruled, purged } = purgeExcluded(merged, latest.iocExcludeRules ?? []);
  const removed = new Set(ruled.iocs.filter((i) => gone.has(i.value.toLowerCase())).map((i) => i.id));
  const kept = { ...merged, iocExcludeRules: latest.iocExcludeRules };
  if (!purged && !removed.size) return kept; // nothing was removed: nothing else is touched
  return {
    ...kept,
    iocs: ruled.iocs.filter((i) => !removed.has(i.id)),
    findings: ruled.findings.map((f) =>
      f.relatedIocs?.some((id) => removed.has(id))
        ? { ...f, relatedIocs: f.relatedIocs.filter((id) => !removed.has(id)) }
        : f,
    ),
  };
}
