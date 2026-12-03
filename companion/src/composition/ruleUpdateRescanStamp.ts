import type { ForensicEvent } from "../analysis/stateTypes.js";
import type { ForensicRowStore } from "../analysis/forensicRows.js";
import { rewriteRows } from "../analysis/forensicRowRewrite.js";
import { rowPages } from "../routes/importSettleRows.js";

/**
 * Mark the forensic rows a rule-update re-scan added (#3175) with a `rule-update:<date>` provenance
 * chip. A row qualifies only when it is NEW to the case (absent from the id list read before this
 * file's import) AND came from this delta's stored file: an old row that merely gained a source by
 * correlation is not a new hit and keeps its provenance. Rows the forensic gate demoted to the
 * super-timeline are not marked — this pass never reads the super-timeline (CLAUDE.md §7).
 */

export function ruleUpdateTag(at: Date = new Date()): string {
  return `rule-update:${at.toISOString().slice(0, 10)}`;
}

export async function forensicIds(store: ForensicRowStore, caseId: string): Promise<Set<string>> {
  return new Set((await store.forensicOutline(caseId)).ids.filter((id): id is string => id !== null));
}

function withTag(tag: string): (e: ForensicEvent) => ForensicEvent {
  return (e) => (e.provenance?.includes(tag) ? e : { ...e, provenance: [...(e.provenance ?? []), tag] });
}

/** Returns how many rows were marked. Call inside the case's state lock. */
export async function stampNewRows(
  store: ForensicRowStore,
  caseId: string,
  before: ReadonlySet<string>,
  storedName: string,
  tag: string,
): Promise<number> {
  const fresh = (await store.forensicOutline(caseId)).ids.filter(
    (id): id is string => id !== null && !before.has(id),
  );
  let marked = 0;
  for await (const page of rowPages(store, caseId, fresh)) {
    const ours = page.filter((r) => r.event.sourceScreenshots.includes(storedName));
    if (ours.length) marked += (await rewriteRows(store, caseId, ours, withTag(tag))).length;
  }
  return marked;
}
