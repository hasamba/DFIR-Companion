import { outlineEvents, type ForensicRowStore, type JournalEntry } from "../analysis/forensicRows.js";
import { iocJournalRef, type ImportBaseline } from "../analysis/importBaseline.js";
import { diffIocs, type IocsDiff } from "../analysis/iocsDiff.js";
import { iocsDiffFromJournal } from "../analysis/iocJournalDiff.js";
import { diffEventOf, diffTimeline, type DiffEvent, type TimelineDiff } from "../analysis/timelineDiff.js";
import {
  diffKeyDigest,
  diffKeyOfFields,
  hasRowFacts,
  rowFactsStamp,
  type FactsStore,
} from "../analysis/rowFacts.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import {
  SLICE_BUDGET_MS,
  forEachYielding,
  mapYielding,
  yieldFullTurn,
} from "../analysis/yieldToEventLoop.js";

/**
 * The settle's post-demote timeline diff against the import's baseline (#1874) — diffTimeline over the
 * whole timeline before and after, computed from the rows that can change it.
 *
 * diffTimeline keys every row by normalized time + description + short host (#3951) and reports the
 * keys present on one side only, each shown as its first row in timeline order. A row that nothing wrote while the import
 * held the case has the same key before and after, so a key such a row holds is on both sides and in
 * neither list. Every other row is one of: a row the import section inserted (after only), a baseline
 * row it changed or removed (its journaled image before, its current row after if still present), or
 * a baseline row whose row facts were unknown at capture (untouched, read now). Their keys are the
 * only keys that can differ; for each, the row facts' key index says whether an untouched row holds it
 * (each hit is checked against the row's real fields), and the rest is decided — presence, first row,
 * order — by those rows and their positions in the two outlines.
 *
 * A legacy full-state baseline (it carries the keyed outline) and a store without row facts keep the
 * full diff. So does a stamp that stopped matching mid-import, from the untouched rows' current keys.
 *
 * The per-row loops run in slices of `budgetMs` that hand the event loop a turn (#3965), so a large
 * case's receipt does not hold every other request; the receipt is the same.
 */
export async function settleTimelineDiff(
  store: ForensicRowStore,
  caseId: string,
  baseline: ImportBaseline,
  budgetMs = SLICE_BUDGET_MS,
): Promise<{ timelineDiff: TimelineDiff; forensicCount: number }> {
  if (baseline.unfresh === undefined || !hasRowFacts(store)) {
    const outline = await store.forensicOutline(caseId);
    const timelineDiff = diffTimeline(outlineEvents(baseline.outline), outlineEvents(outline));
    return { timelineDiff, forensicCount: outline.ids.length };
  }
  const after = await store.forensicOutline(caseId, false);
  const journal = baseline.empty
    ? []
    : baseline.journalToken && store.readImportJournal
      ? await store.readImportJournal(caseId, baseline.journalToken, baseline.journalFence)
      : null;
  // Without the journal the rows the import changed or removed have lost their old keys: no diff
  // can be shown honestly, so the settle fails rather than report a partial one.
  if (!journal) throw new ImportJournalLostError(caseId);
  const timelineDiff = await diffFromRows(store, caseId, baseline, after.rowIds, journal, budgetMs);
  return { timelineDiff, forensicCount: after.ids.length };
}

/**
 * The settle's IOC diff against the import's baseline (#1874): diffIocs over the whole IOC list before
 * and after, computed from the IOC journal when the baseline holds the IOCs as an outline
 * (analysis/iocJournal.ts). A legacy baseline that holds the list itself keeps the full diff.
 */
export async function settleIocsDiff(
  store: ForensicRowStore,
  caseId: string,
  baseline: ImportBaseline,
): Promise<IocsDiff> {
  const ref = iocJournalRef(baseline);
  if (!ref) return diffIocs(baseline.overview.iocs, (await store.loadOverview(caseId)).iocs);
  const diff = store.iocJournal ? await iocsDiffFromJournal(store.iocJournal, ref) : null;
  if (!diff) throw new ImportJournalLostError(caseId);
  return diff;
}

type Row = { timestamp: unknown; description: unknown; severity: unknown; asset: unknown };
type Entry = { pos: number; row: Row; key: string };

// SQL NULL and a JSON null read as a missing field, as outlineEvents maps them.
const field = (v: unknown): unknown => (v === null ? undefined : v);
const rowOf = (f: readonly unknown[]): Row => ({
  timestamp: field(f[0]),
  description: field(f[1]),
  severity: field(f[2]),
  asset: field(f[3]),
});
const keyOfRow = (row: Row): string => diffKeyOfFields(row.timestamp, row.description, row.asset);
const entry = (pos: number, row: Row): Entry => ({ pos, row, key: keyOfRow(row) });
const shown = (row: Row): DiffEvent =>
  diffEventOf({
    timestamp: row.timestamp as string,
    description: row.description as string,
    severity: row.severity as ForensicEvent["severity"],
    asset: row.asset as string | undefined,
  });

async function diffFromRows(
  store: ForensicRowStore & FactsStore,
  caseId: string,
  baseline: ImportBaseline,
  afterRowIds: readonly number[],
  journal: readonly JournalEntry[],
  budgetMs: number,
): Promise<TimelineDiff> {
  const beforePos = new Map(baseline.outline.rowIds.map((rowId, i) => [rowId, i]));
  const afterPos = new Map(afterRowIds.map((rowId, i) => [rowId, i]));
  await yieldFullTurn();
  // Journaled baseline rows, whatever their row id holds now (a removed row's id can be reused).
  const images = new Map<number, ForensicEvent>();
  for (const j of journal) if (beforePos.has(j.rowId) && !images.has(j.rowId)) images.set(j.rowId, j.event);
  const unfresh = (baseline.unfresh ?? baseline.outline.rowIds).filter(
    (rowId) => beforePos.has(rowId) && !images.has(rowId) && afterPos.has(rowId),
  );
  const inserted = afterRowIds.filter((rowId) => !beforePos.has(rowId));
  const current = [...inserted, ...[...images.keys()].filter((rowId) => afterPos.has(rowId)), ...unfresh];
  const keyFields = await store.forensicKeyFields(caseId, current);
  await yieldFullTurn(); // decoding the reply was one block; the first slice after I/O would join it
  const fieldRows = await mapYielding(keyFields, (r) => rowOf(r.fields), budgetMs);
  const fields = new Map(keyFields.map((r, i) => [r.rowId, fieldRows[i]]));
  const before: Entry[] = await mapYielding(
    [...images],
    ([rowId, e]) => entry(beforePos.get(rowId)!, rowOf([e.timestamp, e.description, e.severity, e.asset])),
    budgetMs,
  );
  await forEachYielding(
    unfresh,
    (rowId) => {
      const row = fields.get(rowId);
      if (row) before.push(entry(beforePos.get(rowId)!, row));
    },
    budgetMs,
  );
  const after: Entry[] = [];
  await forEachYielding(
    current,
    (rowId) => {
      const row = fields.get(rowId);
      if (row) after.push(entry(afterPos.get(rowId)!, row));
    },
    budgetMs,
  );
  const explicit = [...new Set([...inserted, ...images.keys(), ...unfresh])];
  const candidates = await candidateKeys(before, after, budgetMs);
  const held = await heldByOthers(store, caseId, candidates, explicit, budgetMs);
  await yieldFullTurn();
  return diffEntries(before, after, held);
}

async function candidateKeys(
  before: readonly Entry[],
  after: readonly Entry[],
  budgetMs: number,
): Promise<Set<string>> {
  const keys = new Set<string>();
  const add = (e: Entry): void => {
    if (e.key !== "|") keys.add(e.key);
  };
  await forEachYielding(before, add, budgetMs);
  await forEachYielding(after, add, budgetMs);
  return keys;
}

// The candidate keys some row outside `explicit` holds. Those rows were not written since capture and
// their facts were known then, so the key index answers; a stamp that no longer matches reads them all.
async function heldByOthers(
  store: ForensicRowStore & FactsStore,
  caseId: string,
  candidates: Set<string>,
  explicit: readonly number[],
  budgetMs: number,
): Promise<Set<string>> {
  if (!candidates.size) return new Set();
  const digests = await mapYielding([...candidates], (k) => diffKeyDigest(k), budgetMs);
  const holders = await store.factsKeyHolders(caseId, rowFactsStamp(), digests, explicit);
  const held = new Set<string>();
  if (holders) {
    await forEachYielding(
      holders,
      (h) => {
        const key = keyOfRow(rowOf(h.fields));
        if (candidates.has(key)) held.add(key);
      },
      budgetMs,
    );
    return held;
  }
  const outline = await store.forensicOutline(caseId);
  await yieldFullTurn(); // as after forensicKeyFields
  const skip = new Set(explicit);
  await forEachYielding(
    outline.rowIds,
    (rowId, i) => {
      if (skip.has(rowId)) return;
      const key = diffKeyOfFields(
        field(outline.timestamps[i]),
        field(outline.descriptions[i]),
        field(outline.assets[i]),
      );
      if (candidates.has(key)) held.add(key);
    },
    budgetMs,
  );
  return held;
}

// diffTimeline's byKey + comparison over the rows that can differ: first row per key in timeline
// order, keys a row outside them holds dropped (they are on both sides), "|" skipped.
function diffEntries(before: readonly Entry[], after: readonly Entry[], held: Set<string>): TimelineDiff {
  const firstByKey = (entries: readonly Entry[]): Map<string, Entry> => {
    const map = new Map<string, Entry>();
    for (const e of [...entries].sort((x, y) => x.pos - y.pos)) {
      if (e.key === "|" || held.has(e.key) || map.has(e.key)) continue;
      map.set(e.key, e);
    }
    return map;
  };
  const b = firstByKey(before);
  const a = firstByKey(after);
  return {
    added: [...a].filter(([key]) => !b.has(key)).map(([, e]) => shown(e.row)),
    removed: [...b].filter(([key]) => !a.has(key)).map(([, e]) => shown(e.row)),
  };
}

/** The import journal went away before the settle read it (the case database was replaced mid-import). */
export class ImportJournalLostError extends Error {
  constructor(caseId: string) {
    super(
      `the import journal of case ${caseId} is gone (was the case database replaced during the import?): ` +
        "this import's changed and removed rows cannot be counted, and it cannot be undone",
    );
    this.name = "ImportJournalLostError";
  }
}
