import { isDeepStrictEqual } from "node:util";
import { citesEvents, renameForgedFindingIds, type AnalysisDelta } from "./responseSchema.js";
import type { ForensicEvent, InvestigationState, IOC } from "./stateTypes.js";
import type { MergePlacedRow, MergeSnapshot, MergeStoredRow } from "./caseSqliteWorkerMerge.js";
import { storedForm, type StateStore } from "./stateStore.js";
import { relayRaises } from "./attackerAddressRaise.js";
import { correlateWithTransfers } from "./webTransferFold.js";
import { clampToYear, dominantYear, yearOf } from "./timeYearClamp.js";
import {
  assembleMerge,
  copyTimeline,
  iocMatchKey,
  mergeIocs,
  upsertForensicEvents,
  type WindowContext,
} from "./stateMerge.js";
import {
  MERGE_FLAG_CLOUD_AUDIT,
  MERGE_FLAG_AWS_LAUNCH,
  MERGE_FLAG_AWS_FLOW,
  MERGE_FLAG_LOAD,
  MERGE_FLAG_PROCESS,
  MERGE_FLAG_TRIGGER,
  correlationKeys,
  mergeIndexEntry,
  mergeTrigger,
} from "./mergeIndex.js";
import { COVERAGE_EVENT_ID } from "./cloudMetadataAccess.js";
import { placeCoverage } from "./incrementalMergeCoverage.js";
import { placeBulkTail, tailIdsFree } from "./incrementalMergeBulkTail.js";
import { selectsObjects } from "./objectLoggingWindow.js";
import { fixedPointsYielding, runTimelineChainYielding } from "./mergeYielding.js";
import {
  SLICE_BUDGET_MS,
  createItemSliceClock,
  createSliceClock,
  mapYielding,
  yieldIfDue,
  yieldSlice,
} from "./yieldToEventLoop.js";
import {
  NEW_ROW_BASE,
  cloudPassWork,
  compareFinal,
  correlationClosure,
  eventOf,
  foldsNextTime,
  raiseMarksOf,
  readBackPayload,
  timeKey,
  type HeldRow,
} from "./incrementalMergeRows.js";

/**
 * The importer merge, reading and writing only what the incoming delta needs (#1874).
 *
 * Today's merge loads the whole case, runs mergeDelta over it and saves it all. This computes the
 * same result from the rows that can matter — the rows the delta names, the rows written outside the
 * merge since the last one, the rows the year clamp moves, the rows a subset-safe correlation pass
 * reads, and every row sharing a correlation bucket with any of them — and writes only what changed,
 * in one transaction that refuses to write if the case changed underneath it. The per-row index that
 * makes that possible is described in caseSqliteWorkerMerge.ts and mergeIndex.ts.
 *
 * Whenever it cannot show the result would be identical, it says why and the caller runs today's full
 * merge instead: a case whose index is missing or from another build, rows another writer changed in
 * bulk, a correlation pass with work to do (the triggers in mergeIndex.ts), a delta that cites events
 * or carries lab intel, duplicate event ids, a timeline not in time order, a correlation bucket
 * spanning most of the case, a cloud coverage row due with no readable cloud time, or a write that
 * raced it.
 *
 * The per-row steps run in slices and the whole-batch passes one by one, with a turn of the event loop
 * whenever a slice of `budgetMs` has run (#3964): other requests no longer wait for the whole merge.
 * The values and their order are the same; the caller holds the case's state lock across every await,
 * so a turn lets readers in (they see the case as stored before the merge, as during the store's own
 * reads) but never another writer of this case.
 */

/** Bump when the merge's semantics or the index's contents change: every case re-indexes once. */
// 2: the cloud coverage row is no trigger (#2504)
// 3: cloud object reads are LOAD rows, not triggers (#2536)
// 4: metadata/storage-key/AWS-compute rows are no triggers; storage-key rows are LOAD rows; the
//    AWS_LAUNCH/AWS_FLOW counts (#2539). Rows indexed under 3 carry neither count bit, so a bump is
//    required: a compute summary arriving over v3-indexed flows would otherwise skip the fallback.
// 5: a CloudTrail selector change that selects S3 object activity is a LOAD row (#2564). Rows
//    indexed under 4 lack that bit, so the merge would not see the object-logging note is due.
// 6: CloudTrail precursor changes and open precursor checks are LOAD rows (#2563). Rows indexed
//    under 5 lack that bit, so a stored check would not be held when its key's change arrives.
// 7: the object-logging coverage row is a LOAD row (#2564 part B). Rows indexed under 6 lack that
//    bit, so a stored dated note would not be held when an earlier object record contradicts it.
// 8: rows carrying an M365 BEC pairing block are LOAD rows (#2570). Rows indexed under 7 lack that
//    bit, so a stored hiding rule or grant would not be held when its partner arrives.
// 9: role assumptions, S3 object records and the bulk-read pass's own rows are LOAD rows; the AWS
//    bit (#2544). Rows indexed under 8 lack them, so a stored summary would not be held and a
//    re-emitted one would be inserted beside it.
// 10: every row carries the hash of its own exact key, and a merged row the hashes of the readings it
//    hides (#3261). Rows indexed under 9 lack them, so a re-imported hidden reading would not be held
//    beside the row that hides it.
// 11: JVM rows and JVM children (the JNDI join's input) are LOAD rows (#3273). Rows indexed under 10
//    lack that bit, so a stored lookup would not be held when its shell child arrives.
// 12: a process row on an IP-named host is signed with the whole address (#3317). Rows indexed under 11
//    carry the old first-octet signature key, so a reading whose only shared key is its signature would
//    be inserted beside the row instead of joining it; a rebuild re-signs them (correlate.withSignature).
// 13: Azure traffic analytics threat rows and open flow rows are LOAD rows (#3724). Rows indexed under
//    12 lack that bit, so a stored flow would not be held when its threat file arrives.
// 14: App Gateway WAF rows and joinable access rows are LOAD rows (#3718). Rows indexed under 13 lack
//    that bit, so a stored request would not be held when its WAF file arrives.
// 15: a device-form path and a drive-letter path of one file join (#4248). A case saved under 14 can hold
//    two such rows with "nothing left to fold" recorded, so they would stay two.
// 16: two typed process starts with different process IDs are never one row (#4269).
// 17: file-transfer rows with request IDs are LOAD rows (#4172), so a stored one is held when the other
//    log arrives.
// 18: the matched text of an access log row is no path or hash of the row (#4302), so its keys changed.
export const MERGE_INDEX_VERSION = 18;

export type IncrementalResult =
  { ok: true; state: InvestigationState; read: number; written: number } | { ok: false; reason: string };

const fallback = (reason: string): IncrementalResult => ({ ok: false, reason });

/** More rows than this to read up front and the full merge costs no more; it re-indexes too. */
function readLimit(rowCount: number): number {
  return Math.max(2000, Math.floor(rowCount / 2));
}

/** Why the stored index cannot carry this merge, or null. */
function snapshotGate(snap: MergeSnapshot | null, stamp: string): string | null {
  if (!snap) return "the case has no stored state yet";
  if (snap.meta?.stamp !== stamp) return "the merge index is missing or from another build";
  if (snap.meta?.stable !== true) return "stored rows may correlate with each other";
  if (snap.stale.length > readLimit(snap.rowCount))
    return `${snap.stale.length} rows were written outside the merge`;
  if (snap.clean.trigger > 0) return "a correlation pass has stored rows to act on";
  return null;
}

export async function mergeIncrementally(
  store: StateStore,
  caseId: string,
  incoming: AnalysisDelta,
  ctx: WindowContext,
  stamp: string,
  budgetMs = SLICE_BUDGET_MS,
): Promise<IncrementalResult> {
  const clock = createSliceClock(budgetMs);
  const snap = await store.mergeSnapshot(caseId);
  const gate = snapshotGate(snap, stamp);
  if (gate || !snap) return fallback(gate ?? "no snapshot");

  const overview = await store.loadMergeOverview(caseId);
  const delta = renameForgedFindingIds(
    incoming,
    ctx.knownFindingIds ?? new Set(overview.findings.map((f) => f.id)),
  );
  if (citesEvents(delta)) return fallback("the delta cites events");
  if (delta.labIntel?.length || overview.labIntel?.length) return fallback("the case holds lab intel");

  const held = await readHeld(store, caseId, snap, delta);
  if (typeof held === "string") return fallback(held);
  const clamped = await clampHeld(store, caseId, snap, held, delta, ctx);
  await yieldIfDue(clock);
  const chained = await chainHeld(snap, held, clamped.working, clamped.year, ctx, budgetMs);
  if (typeof chained === "string") return fallback(chained);
  const taken = await tailIdsFree(store, caseId, chained.rows);
  if (taken) return fallback(taken);
  const rows = chained.coverageDue ? await placeCoverage(store, caseId, held, chained.rows) : chained.rows;
  if (typeof rows === "string") return fallback(rows);
  const limit = Math.max(5000, Math.floor(snap.rowCount / 2));
  const corr = await correlateHeld(store, caseId, snap, held, rows, limit, ctx.distinctBareHosts, budgetMs);
  if (typeof corr === "string") return fallback(corr);
  await yieldIfDue(clock);

  // #4029: the merge worked on own grades. The case stores and shows the rows with their raises on.
  const shown = relayRaises(
    corr.outputs.map((o) => o.event),
    raiseMarksOf([...held.values(), ...corr.input.flatMap((h) => h.stored ?? [])]),
    corr.absorbedInto,
  );
  const iocPart = await mergeIocPart(store, caseId, delta, ctx, overview, [...corr.absorbedInto.keys()]);
  const merged = assembleMerge(
    { ...overview, iocs: iocPart.stored.map((r) => JSON.parse(r.payload) as IOC), forensicTimeline: [] },
    delta,
    ctx,
    {
      ...iocPart.result,
      forensicTimeline: shown,
      absorbedInto: corr.absorbedInto,
    },
  );

  await yieldIfDue(clock);
  const writes = await describeWrites(store, caseId, corr, shown, held, limit, ctx, budgetMs);
  if (typeof writes === "string") return fallback(writes);
  const applied = await applyOrExplain(
    store,
    caseId,
    {
      generation: snap.generation,
      overview: { ...merged, forensicTimeline: [], iocs: [] },
      iocs: {
        updates: iocPart.stored.map((r, i) => ({
          rowId: r.rowId,
          version: r.version,
          entity: merged.iocs[i],
        })),
        inserts: merged.iocs.slice(iocPart.stored.length),
      },
      forensic: {
        deletes: corr.deletes.map((r) => ({ rowId: r.rowId, version: r.version })),
        placed: writes.placed,
      },
      meta: { stamp, stable: !writes.folds },
    },
    merged,
  );
  if (applied) return fallback(applied);
  return { ok: true, state: merged, read: corr.input.length, written: writes.placed.length };
}

/** An apply that failed in a way that does not say whether it committed (analysis/caseMerge.ts). */
export class MergeCommitUnknown extends Error {
  /** `state` is what the write would have stored: a caller can check the case against it (#3583). */
  constructor(
    readonly cause: unknown,
    readonly state?: InvestigationState,
  ) {
    super("the incremental merge's write may or may not have committed");
  }
}

// The apply refuses inside its transaction — nothing written — when the case changed or its stored
// order is not the time order: the caller takes the full path. Any other failure may have come after
// the commit, so it is surfaced as MergeCommitUnknown and never retried by a second merge.
const REFUSALS = new Set(["DFIR_MERGE_CONFLICT", "DFIR_MERGE_UNSORTED"]);

async function applyOrExplain(
  store: StateStore,
  caseId: string,
  plan: Parameters<StateStore["mergeApply"]>[1],
  merged: InvestigationState,
): Promise<string | null> {
  try {
    await store.mergeApply(caseId, plan);
    return null;
  } catch (err) {
    const code = (err as { code?: unknown } | null)?.code;
    if (typeof code === "string" && REFUSALS.has(code)) return (err as Error).message;
    throw new MergeCommitUnknown(err, merged);
  }
}

/**
 * The stored rows the delta names, the cloud coverage row (placeCoverage replaces it), every stale
 * row, and every row a subset-safe pass reads.
 */
async function readHeld(
  store: StateStore,
  caseId: string,
  snap: MergeSnapshot,
  delta: AnalysisDelta,
): Promise<Map<number, MergeStoredRow> | string> {
  const incomingIds = [
    // Work-log rows included: the upsert skips them, and a stored row read for nothing is harmless.
    ...new Set((delta.forensicEvents ?? []).map((e) => e.id)),
  ];
  const named = await store.mergeRows(caseId, { ids: [...incomingIds, COVERAGE_EVENT_ID] });
  if (new Set(named.map((r) => eventOf(r).id)).size !== named.length)
    return "an event id the merge reads is stored more than once";
  const stale = snap.stale.length ? await store.mergeRows(caseId, { rowIds: snap.stale }) : [];
  // Every row a subset-safe pass reads (mergeIndex.ts mergeLoadAlways), so it sees all of its input.
  const always = snap.clean.load ? await store.mergeRows(caseId, { flagMask: MERGE_FLAG_LOAD }) : [];
  if (always.length > readLimit(snap.rowCount)) return `${always.length} rows feed a correlation pass`;
  const held = new Map<number, MergeStoredRow>();
  for (const r of [...named, ...stale, ...always]) held.set(r.rowId, r);
  return held;
}

const isClean = (r: MergeStoredRow): boolean => !!r.index && r.index.version === r.version;

/**
 * Upsert the delta into the held rows, then the dominant year over the WHOLE case (the stored
 * histogram of the clean rows not held, plus the held rows as they now read), then every clean row
 * the clamp would move — held too, and the upsert run again over them.
 */
async function clampHeld(
  store: StateStore,
  caseId: string,
  snap: MergeSnapshot,
  held: Map<number, MergeStoredRow>,
  delta: AnalysisDelta,
  ctx: WindowContext,
): Promise<{ working: HeldRow[]; year: number | null }> {
  let working = upsert([...held.values()], delta, ctx);
  const years = new Map(snap.years);
  for (const r of held.values()) {
    if (isClean(r) && r.index!.year !== null) years.set(r.index!.year, (years.get(r.index!.year) ?? 0) - 1);
  }
  for (const h of working) {
    const y = yearOf(h.event.timestamp);
    if (y !== null) years.set(y, (years.get(y) ?? 0) + 1);
  }
  const year = dominantYear(new Map([...years].filter(([, n]) => n > 0)));
  if (year !== null) {
    const movers = await store.mergeRows(caseId, { clampYear: year, excludeRowIds: [...held.keys()] });
    if (movers.length) {
      for (const r of movers) held.set(r.rowId, r);
      working = upsert([...held.values()], delta, ctx);
    }
  }
  // The dated object-logging note starts at the earliest AWS row of the whole case (#2544): with a
  // selector change held, hold the earliest clean AWS row not yet held. After the clamp, so no row
  // left unheld moves; the held rows then contain the case's earliest AWS row, first in timeline order.
  if (working.some((h) => selectsObjects(h.event))) {
    const [first] = await store.mergeRows(caseId, { earliestAws: true, excludeRowIds: [...held.keys()] });
    if (first) {
      held.set(first.rowId, first);
      working = upsert([...held.values()], delta, ctx);
    }
  }
  return { working, year };
}

/** copyTimeline + upsertForensicEvents over the held rows in stored order, new rows after them. */
function upsert(rows: readonly MergeStoredRow[], delta: AnalysisDelta, ctx: WindowContext): HeldRow[] {
  const ordered = [...rows].sort((a, b) => a.ordinal - b.ordinal);
  const timeline = copyTimeline(ordered.map(eventOf));
  upsertForensicEvents(timeline, delta, ctx);
  return timeline.map((event, i) =>
    i < ordered.length
      ? { stored: ordered[i], event, pre: ordered[i].ordinal }
      : { event, pre: NEW_ROW_BASE + (i - ordered.length) },
  );
}

/**
 * The chain over the held rows. With no trigger in the case (checked on every held row before and
 * after the chain; the clean rows' flags were checked by the snapshot) every pass is the identity or
 * a per-row rewrite, and the subset-safe passes see every row they read.
 */
async function chainHeld(
  snap: MergeSnapshot,
  held: ReadonlyMap<number, MergeStoredRow>,
  working: readonly HeldRow[],
  year: number | null,
  ctx: WindowContext,
  budgetMs: number,
): Promise<{ rows: HeldRow[]; coverageDue: boolean } | string> {
  const rowClock = createItemSliceClock(budgetMs);
  for (const h of working) {
    const why = mergeTrigger(h.event);
    if (why) return `a correlation pass has work: ${why}`;
    if (rowClock.due()) await yieldSlice(rowClock);
  }
  const bulk = cloudPassWork(working.map((h) => h.event));
  if (bulk) return bulk;
  const chained = await runTimelineChainYielding(
    working.map((h) => h.event),
    [],
    ctx.timestamp,
    (events) => clampToYear(events, year),
    false,
    ctx.distinctBareHosts,
  );
  // Rows are matched back to held rows in order; only the bulk-read pass may move its own rows (#2544).
  const rows = placeBulkTail(working, chained);
  if (typeof rows === "string") return rows;
  // The pass reads the rows as the year clamp left them; judge them that way too (#2536).
  const bulkAfter = cloudPassWork(chained);
  if (bulkAfter) return bulkAfter;
  // The case-wide counts after this merge: stored counts of the clean rows, less the held clean
  // rows' stored flags, plus every held row as it now reads. process/cloud drive the metadata
  // coverage row (#2504); launch/flow the AWS flow attribution passes (#2539).
  let { process, cloud, launch, flow } = snap.clean;
  for (const r of held.values()) {
    if (!isClean(r)) continue;
    const stored = r.index!.flags;
    if (stored & MERGE_FLAG_PROCESS) process--;
    if (stored & MERGE_FLAG_CLOUD_AUDIT) cloud--;
    if (stored & MERGE_FLAG_AWS_LAUNCH) launch--;
    if (stored & MERGE_FLAG_AWS_FLOW) flow--;
  }
  rowClock.restart();
  for (const h of rows) {
    const flags = mergeIndexEntry(h.event).flags;
    if (flags & MERGE_FLAG_TRIGGER) return `a correlation pass has work: ${mergeTrigger(h.event)}`;
    if (flags & MERGE_FLAG_PROCESS) process++;
    if (flags & MERGE_FLAG_CLOUD_AUDIT) cloud++;
    if (flags & MERGE_FLAG_AWS_LAUNCH) launch++;
    if (flags & MERGE_FLAG_AWS_FLOW) flow++;
    if (rowClock.due()) await yieldSlice(rowClock);
  }
  // With no flow the attribution passes map nothing; with no launch the attribution index is empty.
  if (launch > 0 && flow > 0) return "a correlation pass has work: AWS compute record and VPC flow";
  // Due: the full merge would replace the coverage row; placeCoverage does it the same way (#2504).
  return { rows, coverageDue: cloud > 0 && process === 0 };
}

interface Correlated {
  input: HeldRow[];
  /** Clean rows read only for their correlation buckets. */
  around: Map<number, ForensicEvent>;
  outputs: { event: ForensicEvent; t: number | null; pre: number }[];
  absorbedInto: Map<string, string>;
  deletes: MergeStoredRow[];
  storedOf: Map<string, MergeStoredRow>;
  seed: Set<string>;
}

/**
 * Correlation over every bucket the held rows touch, whole, in the pre-sort order; then each output
 * row's first appearance, its stored row, and its place in the final order.
 */
async function correlateHeld(
  store: StateStore,
  caseId: string,
  snap: MergeSnapshot,
  held: ReadonlyMap<number, MergeStoredRow>,
  rows: readonly HeldRow[],
  limit: number,
  distinctBareHosts: ReadonlySet<string> | undefined,
  budgetMs: number,
): Promise<Correlated | string> {
  const clock = createSliceClock(budgetMs);
  const seed = new Set<string>(snap.dirtyKeys);
  const keysOf = await mapYielding(rows, (h) => correlationKeys(h.event), budgetMs);
  for (const keys of keysOf) for (const k of keys) seed.add(k);
  for (const r of held.values()) for (const k of r.index?.keys ?? []) seed.add(k);
  const aroundRows = await correlationClosure(store, caseId, seed, new Set(held.keys()), limit);
  if (!aroundRows) return "a correlation bucket spans most of the case, or a row changed";
  const aroundEvents = await mapYielding(aroundRows, (r) => eventOf(r), budgetMs);
  const around = new Map(aroundRows.map((r, i) => [r.rowId, aroundEvents[i]]));
  const input: HeldRow[] = [
    ...rows,
    ...aroundRows.map((r) => ({ stored: r, event: around.get(r.rowId)!, pre: r.ordinal })),
  ].sort((a, b) => a.pre - b.pre);
  const ids = input.map((h) => h.event.id);
  if (new Set(ids).size !== ids.length) return "duplicate event ids in a correlation bucket";
  const storedIds = input.filter((h) => h.stored).map((h) => h.event.id);
  const counts = await store.mergeIdCounts(caseId, storedIds);
  if (storedIds.some((id) => counts[id] !== 1)) return "an event id is stored more than once";

  await yieldIfDue(clock);
  const {
    events: folded,
    absorbedInto,
    correlated,
  } = correlateWithTransfers(
    input.map((h) => h.event),
    distinctBareHosts?.size ? { distinctBareHosts } : {},
  );
  await yieldIfDue(clock);
  const preOf = new Map(input.map((h) => [h.event.id, h.pre]));
  const firstPre = new Map<string, number>();
  // Only correlation moves a row to its earliest member's place; a gateway row keeps its own (#4172).
  for (const [from, to] of correlated) {
    firstPre.set(to, Math.min(firstPre.get(to) ?? Infinity, preOf.get(from) ?? Infinity));
  }
  const outputs = folded
    .map((event) => ({
      event,
      t: timeKey(event),
      pre: Math.min(preOf.get(event.id) ?? Infinity, firstPre.get(event.id) ?? Infinity),
    }))
    .sort(compareFinal);
  const survivors = new Set(folded.map((e) => e.id));
  const deletes = input.filter((h) => h.stored && !survivors.has(h.event.id)).map((h) => h.stored!);
  const storedOf = new Map(input.filter((h) => h.stored).map((h) => [h.event.id, h.stored!]));
  return { input, around, outputs, absorbedInto, deletes, storedOf, seed };
}

/**
 * What the merge writes: every output row at its place, in its stored form, with its index — unless
 * it is a row read only for its buckets that came out exactly as it went in. Also whether the next
 * merge would fold stored rows (then it must take the full path, as today's merge folds them then).
 */
async function describeWrites(
  store: StateStore,
  caseId: string,
  corr: Correlated,
  shown: readonly ForensicEvent[],
  held: ReadonlyMap<number, MergeStoredRow>,
  limit: number,
  ctx: Pick<WindowContext, "timestamp" | "distinctBareHosts">,
  budgetMs: number,
): Promise<{ placed: MergePlacedRow[]; folds: boolean } | string> {
  const at = ctx.timestamp;
  const stored = await mapYielding(shown, (e) => storedForm(e), budgetMs);
  // As the next merge will read each row back: its stored form, parsed and upgraded, raises off.
  const values = await mapYielding(stored, (s) => readBackPayload(JSON.stringify(s)), budgetMs);
  const clean = await fixedPointsYielding(values, at, ctx.distinctBareHosts, budgetMs);
  const oldKeys = new Set<string>(corr.seed);
  for (const r of corr.deletes) for (const k of r.index?.keys ?? correlationKeys(eventOf(r))) oldKeys.add(k);
  const inputRowIds = new Set(corr.input.filter((h) => h.stored).map((h) => h.stored!.rowId));
  const folds = await foldsNextTime(
    store,
    caseId,
    values,
    oldKeys,
    inputRowIds,
    limit,
    ctx.distinctBareHosts,
    budgetMs,
  );
  if (folds === null) return "a correlation bucket spans most of the case, or a row changed";
  const placed = await mapYielding(
    corr.outputs,
    (o, i): MergePlacedRow => {
      const row = corr.storedOf.get(o.event.id);
      const before = row && !held.has(row.rowId) ? corr.around.get(row.rowId) : undefined;
      const unchanged = !!before && isDeepStrictEqual(before, o.event);
      return {
        ...(row ? { rowId: row.rowId, version: row.version } : {}),
        entity: stored[i],
        timeMs: o.t,
        pre: o.pre,
        ...(unchanged ? {} : { index: { ...mergeIndexEntry(values[i]), clean: clean[i] } }),
      };
    },
    budgetMs,
  );
  return { placed, folds };
}

async function mergeIocPart(
  store: StateStore,
  caseId: string,
  delta: AnalysisDelta,
  ctx: WindowContext,
  overview: InvestigationState,
  absorbedIds: readonly string[],
): Promise<{ stored: MergeStoredRow[]; result: ReturnType<typeof mergeIocs> }> {
  const lowered = new Set<string>();
  const aliasIds = new Set<string>();
  for (const ioc of delta.iocs) {
    const lower = iocMatchKey(ioc);
    if (lower === null) continue;
    lowered.add(lower);
    const alias = ctx.iocAliases?.[lower];
    if (alias !== undefined) aliasIds.add(alias);
  }
  const candidates = lowered.size
    ? await store.mergeIocCandidates(caseId, [...lowered], [...aliasIds])
    : { rows: [], nextSeq: 1 };
  const citing = await store.mergeIocsCiting(caseId, absorbedIds);
  const byRow = new Map<number, MergeStoredRow>();
  for (const r of [...candidates.rows, ...citing]) byRow.set(r.rowId, r);
  const stored = [...byRow.values()].sort((a, b) => a.ordinal - b.ordinal);
  const result = mergeIocs(
    stored.map((r) => JSON.parse(r.payload) as IOC),
    delta,
    ctx,
    overview.iocExcludeRules,
    candidates.nextSeq,
  );
  return { stored, result };
}
