import { randomUUID } from "node:crypto";
import { SUPER_WRITTEN_DIRECT } from "../importMeta.js";
import { appendOverBudget, overBudgetRows } from "./bulkOverBudget.js";
import type { ForensicEvent, InvestigationState, Severity } from "../stateTypes.js";
import { demoteBelowSeverity } from "../forensicGate.js";
import { downgradeFirstPartyEgress } from "../firstPartyEgress.js";
import { downgradeGenericSysmonRegistry } from "../genericSysmonRegistry.js";
import { createToolStoreCollector } from "../toolStoreFolder.js";
import type { MappedEvent, SiemEvent } from "../siemImport.js";
import { aggregateEvents } from "../eventAggregate.js";
import { trimRankedIocSink, type SiemIoc } from "../iocSink.js";
import { applySeverityFloor } from "../severityFloor.js";
import { toUtcIso } from "../timeUtc.js";
import { deltaSchema } from "../responseSchema.js";
import { mergeHostRenameRecords, type HostRenameRecord } from "../hostRenameRecord.js";
import { mergeEvictions, type SuperEviction } from "../superTimelineStore.js";
import { prepareRows, vrBulkInternals, type VelociraptorImportOptions } from "../velociraptorImport.js";
import { isCollectorEvidenceRow } from "../collectorChildren.js";
import { learnWholeFile } from "../aiAgentHostLabels.js";
import {
  openVelociraptorRowStream,
  type Row,
  type RowStreamFormat,
  type RowStreamItem,
} from "../velociraptorRowStream.js";
import type { ImportContext } from "./importContext.js";
import { abortIfCancelled, mergeAndSaveDelta } from "./importState.js";
import { reportBulkEviction } from "./bulkEvictionReport.js";
import { commitBulkSuperCap, withBulkSuperHold } from "./bulkSuperHold.js";
import { forgetRunTags, noteRunTags } from "./bulkRunTagLedger.js";
import {
  afterCommit,
  bulkRunSummary,
  logBulkDone,
  recordBulkDebug,
  commitFinalMerge,
  FinalMergeOutcomeUnknown,
  rollbackBulkRun,
  type BulkRunTotals,
} from "./bulkRunFinish.js";
import type { SectionMemoryCheck } from "../importMemoryGuard.js";
import { hostNote, hostSummary } from "../importHosts.js";

/**
 * The bounded Velociraptor import (#1439): rows in, one batch at a time; events out, one batch at a
 * time; nothing held for the whole file.
 *
 * The whole-file driver (`importVelociraptor`) parses every row, maps every event, aggregates,
 * merges the lot into the in-memory case state and saves; the settle seam then loads, stamps, saves,
 * dual-writes, tags, saves, demotes and saves again. For a 100k-row MFT (~800k MACB events) that
 * is ten live copies of the expansion and four full-table rewrites — 17 GB, and the OOM killer.
 *
 * This driver keeps the ORDER the seam guarantees (merge-all → deterministic tagger → demote,
 * CLAUDE.md §7) but runs it per batch, and turns "write everything to the forensic table, then
 * delete what is Info" into "tag first, then write only what the gate keeps": a row the tagger
 * raises out of Info is kept, exactly as demote-after-tag would have kept it; a row still Info after
 * the tagger goes to the super-timeline only, exactly where demote would have moved it. Every row
 * reaches the super-timeline (the dual-write), so the raw record is as complete as before.
 *
 * What differs from the whole-file driver, on purpose and stated in the timeline note: repeat
 * collapsing (`aggregate`) and PowerShell script-block consolidation are per batch, so a repeat
 * straddling a batch boundary counts as two rows, and fragments more than a batch apart are not
 * re-joined. The event cap (DFIR_MAX_EVENTS) bounds what enters the FORENSIC table — graded rows —
 * not the raw record, whose own cap (DFIR_SUPERTIMELINE_MAX) the super store enforces itself.
 */

// Rows per batch when DFIR_IMPORT_BATCH_ROWS is unset or invalid.
export const DEFAULT_BULK_BATCH_ROWS = 5000;
// Inputs at or above this many bytes take the bulk path when a sink is wired (DFIR_IMPORT_BULK_MIN_MB).
export const DEFAULT_BULK_MIN_MB = 8;
// Most an IOC's extractedFrom list grows to on this path — a hash seen in 100k rows links to the
// first 200; the approximate matcher covers the rest, as it does for a capped event today.
const MAX_EXTRACTED_FROM = 200;
const DEFAULT_MAX_IOCS = 5000;
// Rows a batch maps between yields to the event loop (#2727) — about a second of mapping at most.
const MAP_YIELD_ROWS = 1000;

export function readBulkBatchRows(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env.DFIR_IMPORT_BATCH_ROWS);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : DEFAULT_BULK_BATCH_ROWS;
}

export function readBulkMinBytes(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.DFIR_IMPORT_BULK_MIN_MB;
  if (raw === undefined || raw.trim() === "") return DEFAULT_BULK_MIN_MB * 1024 * 1024;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n * 1024 * 1024) : DEFAULT_BULK_MIN_MB * 1024 * 1024;
}

/** One batch's tagger pass: the same events back, severity/MITRE raised where a rule matched. */
export interface BatchTagger {
  /** `onTagIds` hears the ids of the tags it is about to write — the run's rollback removes those (#3582). */
  apply(
    caseId: string,
    events: ForensicEvent[],
    onTagIds?: (ids: readonly string[]) => void,
  ): Promise<{ events: ForensicEvent[]; matched: number }>;
  rulesHash: string;
  /** The rules' provenance label, read with the hash (#3583); absent when it could not be worked out. */
  rulePack?: string;
}

export interface BulkRunSummary {
  label: string;
  path: "bulk";
  mode: "forensic" | "super-only";
  rows: number;
  events: number;
  forensicKept: number;
  superAppended: number;
  batches: number;
  tagged: number;
  rulesHash: string | null;
  rulePack?: string;
  startedAt: string;
  finishedAt: string;
}

/**
 * What the bulk driver needs from the composition layer, and nothing else. `appendForensic` and
 * `appendSuper` are the stores' indexed appends (no whole-state load) — `appendForensic` also owns
 * the analyst-work-log guard mergeDelta applies at the forensic door, which lives above this layer;
 * `openTagger` loads the ruleset once per import and returns null when the automatic tagger is off;
 * `forensicMinSeverity` is the case's gate as demote resolves it.
 */
export interface BulkImportSink {
  minBytes: number;
  batchRows: number;
  /** The case database's rollback fence, read before the first batch (#1480). */
  beginRun(caseId: string): Promise<number>;
  /**
   * Remove every row `run` appended above its fence — both timelines in one transaction — then
   * the tagger tags written for them (#1480). Throws only when the rows could not be removed.
   */
  rollback(caseId: string, run: BulkRunHandle): Promise<BulkRollbackSummary>;
  appendForensic(caseId: string, events: ForensicEvent[]): Promise<number>;
  /** The rows as the case's `attacker` labels grade them now, in order; asked per batch (#4029). */
  openAttackerRaise?(caseId: string): Promise<(events: ForensicEvent[]) => ForensicEvent[]>;
  /** The rows with the case's named-location labels (#4054), in order; asked per batch. */
  openNamedLabel?(caseId: string): Promise<(events: ForensicEvent[]) => ForensicEvent[]>;
  /** Retained rows AND what the cap dropped to make room (#1535) — the bulk path is the one most
   * likely to hit the cap, so it must not be the one that reports nothing. */
  appendSuper(
    caseId: string,
    events: ForensicEvent[],
    /** #2816: the run's fence. The cap then evicts only rows above it — see `commitSuperCap`. */
    holdRowId?: number,
  ): Promise<{ retained: number; evicted: SuperEviction }>;
  /**
   * The run's commit step for the super-timeline cap (#2816): one plain cap pass that carries out
   * the evictions the run's appends held. The driver passes a fence to `appendSuper` only when the
   * sink has this, so a sink without it keeps the cap's per-append behaviour.
   */
  commitSuperCap?(caseId: string): Promise<SuperEviction>;
  /** #3572: hold the case's unstar evictions while a fenced run is open — see withBulkSuperHold. */
  holdSuperEvictions?(caseId: string): () => void;
  /** The run's forensic rows its cap passes dropped, which the settle puts back (#2816). */
  superMissingOfRun?(caseId: string, run: BulkRunHandle): Promise<number>;
  openTagger(caseId: string, mode: "forensic" | "super-only"): Promise<BatchTagger | null>;
  forensicMinSeverity(caseId: string): Promise<Severity>;
  /** With `caseId` the line also lands in the case's own log (#1438). */
  log(msg: string, caseId?: string): void;
  onSuperTimeline?(caseId: string): void;
  onTags?(caseId: string): void;
  /** Called only once the run has committed (#3576): a rolled-back run leaves no record. */
  recordRun?(caseId: string, summary: BulkRunSummary): Promise<void>;
  /**
   * The import memory guard's re-check for this import (#2812), or null when there is nothing to
   * re-check. A forensic run calls it with its kept rows before each batch's write: the guard's
   * admission was capped by DFIR_MAX_EVENTS, and this path keeps every graded row.
   */
  openMemoryCheck?(caseId: string): Promise<SectionMemoryCheck | null>;
}

/**
 * What a rollback needs to find one run's rows (#1480): the run's own `importBatchId` — stamped
 * on every event it wrote, the ownership test — and the fence (the case database's highest row id
 * before the run) that bounds the scan to rows appended after the run began. Neither alone is
 * enough: a super-only re-run reuses stable ids (its append dedups rows an earlier run owns), and
 * another run can append after the same fence.
 */
export interface BulkRunHandle {
  importBatchId: string;
  fence: number;
  mode: "forensic" | "super-only";
}

export interface BulkRollbackSummary {
  forensic: number;
  super: number;
  tags: number;
  /** The rows are gone but their tagger tags could not be removed, retries spent: "after N attempt(s): <error>". */
  tagsError?: string;
}

export interface BulkImportOpts {
  label: string;
  /** Forensic ids are `${idPrefix}e${n}`; super-only ids are `${idPrefix}-e${n}` (the stable idBase). */
  idPrefix: string;
  importedAt: string;
  velociraptor?: VelociraptorImportOptions;
  minSeverity?: Severity;
  veloUrl?: string;
  onProgress?: (done: number, total: number) => void;
  /** Forensic entry only (#2816): what the cap dropped in the whole run, once, after it committed. */
  onSuperEvicted?: (evicted: SuperEviction) => void;
  onRunEvicted?: (raw: SuperEviction, run: BulkRunHandle) => void; // a collect counts for itself (#2831)
  /** Super-only mode: this artifact's share of the hunt's DFIR_SUPERTIMELINE_MAX (#1982). */
  superMaxEvents?: number;
  /** #2425: the import job's Cancel, checked before each batch and the final merge (→ rollback). */
  signal?: AbortSignal;
}

export interface BulkImportResult {
  rows: number;
  events: number;
  forensicKept: number;
  superAppended: number;
  /** What the super-timeline's cap dropped across every batch (#1535); undefined when nothing went. */
  superEvicted?: SuperEviction;
  batches: number;
  dropped: number; // rows not represented (below floor / over the forensic cap)
  hostname: string;
  hosts?: string[]; // every host name read, when more than one (#4374)
  format: string;
  iocs: SiemIoc[];
  eventIdByAggKey: Map<string, string>; // only keys an IOC references — bounded by the IOC sink
  detections: number;
  hostRenames: HostRenameRecord[]; // what this file taught the case (#1495), seeded from what it knew
  collectorHostnames: string[];
  /** For the caller's own commit point: what to roll back if its merge/save fails (#1480). */
  run: BulkRunHandle;
  /** The run record (#3576). Super-only writes it at its own commit; forensic leaves it to the caller's. */
  record: BulkRunSummary;
}

/**
 * Where the bulk driver's rows come from (#2705): one string, or a file read a record at a time.
 * `bytes` sizes the progress estimate and the log line; `open` returns a fresh reader each call (the
 * driver reads twice — the evidence pass, then the mapping pass), or null for a shape it cannot stream.
 */
export interface BulkRowSource {
  bytes: number;
  open(): { format: RowStreamFormat; rows: Iterable<RowStreamItem> | AsyncIterable<RowStreamItem> } | null;
}

/** The in-memory source: the text path, unchanged — `bytes` is the string's length, as it always was. */
export function textRowSource(text: string): BulkRowSource {
  return { bytes: text.length, open: () => openVelociraptorRowStream(text) };
}

const asSource = (input: string | BulkRowSource): BulkRowSource =>
  typeof input === "string" ? textRowSource(input) : input;

const isAbort = (err: unknown): boolean => (err as Error | null)?.name === "AbortError";

/** True when the sink is wired and the input is big enough to take the bulk path. */
export function bulkPathApplies(sink: BulkImportSink | undefined, text: string): sink is BulkImportSink {
  return !!sink && text.length >= sink.minBytes;
}

// The whole-file driver's SiemEvent → ForensicEvent shape (importVelociraptor + mergeDelta's
// `created` branch), applied per event here because nothing downstream re-shapes a bulk row.
function toForensicEvent(
  e: SiemEvent,
  id: string,
  opts: BulkImportOpts,
  stamp: { importedAt: string; importBatchId: string },
): ForensicEvent {
  const { aggKey: _aggKey, ...rest } = e;
  const endTs = e.endTimestamp !== undefined ? toUtcIso(e.endTimestamp) : undefined;
  return {
    ...rest,
    id,
    timestamp: toUtcIso(e.timestamp),
    ...(endTs !== undefined ? { endTimestamp: endTs } : {}),
    mitreTechniques: [...new Set(e.mitreTechniques)],
    relatedFindingIds: [],
    sourceScreenshots: [opts.label],
    sources: e.sources?.length ? [...new Set(e.sources)] : ["Velociraptor"],
    ...(opts.veloUrl ? { veloUrl: opts.veloUrl } : {}),
    importedAt: stamp.importedAt,
    importBatchId: stamp.importBatchId,
  };
}

// Resolve, for every IOC in the sink, the aggKeys THIS batch minted ids for. Batch-local lookup, so
// the id map never outlives the batch; only the resolved (aggKey → id) pairs are kept, at most
// MAX_EXTRACTED_FROM per IOC.
function resolveBatchIocLinks(
  sink: Map<string, SiemIoc>,
  batchIdByAggKey: Map<string, string>,
  resolved: Map<string, string>,
): void {
  if (!batchIdByAggKey.size) return;
  for (const ioc of sink.values()) {
    const keys = ioc.sourceAggKeys;
    if (!keys?.length) continue;
    let linked = 0;
    for (const k of keys) {
      if (resolved.has(k)) {
        if (++linked >= MAX_EXTRACTED_FROM) break;
        continue;
      }
      const id = batchIdByAggKey.get(k);
      if (id) {
        resolved.set(k, id);
        if (++linked >= MAX_EXTRACTED_FROM) break;
      }
    }
  }
}

// Cut each IOC's link list back to the keys that resolved, first MAX_EXTRACTED_FROM in order —
// exactly what the result's extractedFrom keeps — so the next batch's per-row merge and link walk
// cost the batch's size, not the rows already stored (#2727). A key that did not resolve in its own
// batch was never minted (below the floor); only a later batch minting the SAME aggKey could resolve
// it, and linking to that different event is not intended. New objects, the sink's entries replaced.
function compactIocLinks(sink: Map<string, SiemIoc>, resolved: Map<string, string>): void {
  for (const [key, ioc] of sink) {
    const keys = ioc.sourceAggKeys;
    if (!keys?.length) continue;
    const kept = keys.filter((k) => resolved.has(k)).slice(0, MAX_EXTRACTED_FROM);
    if (kept.length === keys.length) continue;
    const { sourceAggKeys: _old, ...rest } = ioc;
    sink.set(key, kept.length ? { ...rest, sourceAggKeys: kept } : rest);
  }
}

function yieldToLoop(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

function mb(bytes: number): string {
  return (bytes / (1024 * 1024)).toFixed(0);
}

interface BatchOutcome {
  events: ForensicEvent[];
  rowsIn: number;
  detections: number;
  belowFloor: number; // grouped events the analyst's severity floor removed (#1736)
  /** Rows under a spent hunt budget's floor, for the super-timeline alone (#4384). */
  overBudget: ForensicEvent[];
}

// Normalize + consolidate + map + aggregate ONE batch of rows into forensic-shaped events with ids
// continuing from `nextIndex`. Pure apart from the shared parse context (IOC sink, host tally,
// rename ledger), which the whole-file driver shares across its rows the same way. The row loop
// yields every MAP_YIELD_ROWS rows so one batch does not hold the event loop for seconds (#2727);
// lineage resolution, aggregation and id minting stay one synchronous tail after it.
async function mapBatch(
  rows: Row[],
  vrCtx: ReturnType<typeof vrBulkInternals.newVrCtx>,
  opts: BulkImportOpts,
  mode: "forensic" | "super-only",
  nextIndex: { n: number; batch: number },
  stamp: { importedAt: string; importBatchId: string },
  batchIdByAggKey: Map<string, string>,
): Promise<BatchOutcome> {
  const prepared = prepareRows(rows);
  const mapped: MappedEvent[] = [];
  let detections = 0;
  for (let i = 0; i < prepared.length; i++) {
    if (i > 0 && i % MAP_YIELD_ROWS === 0) await yieldToLoop();
    const r = vrBulkInternals.mapRowToEvents(prepared[i], vrCtx);
    for (const m of r.events) mapped.push(m);
    detections += r.detections;
  }
  vrCtx.lineage.resolve(); // every spawn was primed before the first batch, so per-batch resolution is complete (#1500)
  vrBulkInternals.settleIocRanks(vrCtx); // after lineage, so a claimed collector row ranks nothing (#3432)
  const vr = opts.velociraptor ?? {};
  // Copies of one source file, noted per batch (#1558). A group split across two batches is counted
  // in each batch apart; a batch holds thousands of rows, so a DetectRaptor hit list sits in one.
  const { events: grouped } = aggregateEvents(vrBulkInternals.markSharedSourceMtime(mapped), {
    aggregate: mode === "super-only" ? false : vr.aggregate,
    minSeverity: vr.minSeverity,
    maxEvents: Number.MAX_SAFE_INTEGER,
  });
  const floored = applySeverityFloor(grouped, opts.minSeverity);
  const events: ForensicEvent[] = [];
  for (const e of floored) {
    nextIndex.n++;
    const id = mode === "forensic" ? `${opts.idPrefix}e${nextIndex.n}` : `${opts.idPrefix}-e${nextIndex.n}`;
    if (e.aggKey) batchIdByAggKey.set(e.aggKey, id);
    events.push(toForensicEvent(e, id, opts, stamp));
  }
  const overBudget = overBudgetRows(grouped, opts.minSeverity).map((e, i) =>
    toForensicEvent(e, `${opts.idPrefix}b${nextIndex.batch}-${i + 1}`, opts, stamp),
  );
  nextIndex.batch++;
  return {
    events,
    rowsIn: rows.length,
    detections,
    belowFloor: grouped.length - floored.length,
    overBudget,
  };
}

/**
 * Run the batched import. Returns null when the text is not a shape the row reader streams, so the
 * caller falls back to the whole-file driver. In "forensic" mode the caller must hold the case's
 * state lock for the whole run: a concurrent whole-state save truncates the forensic table to its
 * own array length and would drop rows these batches appended.
 */
export function runVelociraptorBulk(
  sink: BulkImportSink,
  caseId: string,
  input: string | BulkRowSource,
  opts: BulkImportOpts,
  mode: "forensic" | "super-only",
): Promise<BulkImportResult | null> {
  if (mode === "forensic") return runBulk(sink, caseId, input, opts, mode); // held by its caller
  return withBulkSuperHold(sink, caseId, (release) => runBulk(sink, caseId, input, opts, mode, release));
}

async function runBulk(
  sink: BulkImportSink,
  caseId: string,
  input: string | BulkRowSource,
  opts: BulkImportOpts,
  mode: "forensic" | "super-only",
  release = (): void => {},
): Promise<BulkImportResult | null> {
  const source = asSource(input);
  const stream = source.open();
  if (!stream) return null;
  const startedAt = new Date().toISOString();
  // The file's own rename evidence must be complete BEFORE the first batch is attributed and written
  // (#1489): a batch already appended cannot be re-homed when the 6011 row turns up later, so an
  // evidence-only pass streams the rows once more, mapping nothing. This is what keeps the bulk and
  // whole-file drivers byte-for-byte identical on host identity, whatever the row order or batch size.
  const evidence = source.open();
  if (!evidence) return null;
  const t0 = performance.now();
  const stamp = { importedAt: opts.importedAt, importBatchId: randomUUID() };
  const run: BulkRunHandle = { importBatchId: stamp.importBatchId, fence: await sink.beginRun(caseId), mode };
  // Super-only runs add nothing to the forensic table, and the super store enforces its own cap.
  const memoryCheck =
    mode === "forensic" ? ((await sink.openMemoryCheck?.(caseId).catch(() => null)) ?? null) : null;
  const vr = opts.velociraptor ?? {};
  const vrCtx = vrBulkInternals.newVrCtx(vr);
  const maxIocs = vr.maxIocs ?? DEFAULT_MAX_IOCS;
  const forensicBudget = mode === "forensic" ? (vr.maxEvents ?? Number.MAX_SAFE_INTEGER) : 0;
  // A super-only hunt shares one cap across its artifacts (#1982): offer no more than this one's share.
  const superBudget = mode === "super-only" ? (opts.superMaxEvents ?? Number.MAX_SAFE_INTEGER) : Infinity;
  let superOffered = 0;
  const gate = mode === "forensic" ? await sink.forensicMinSeverity(caseId) : null;
  const tagger = await sink.openTagger(caseId, mode);
  // The tool-folder check needs a kit's Info file rows, which each batch demotes (#1970 review).
  const toolStores = mode === "forensic" && gate ? createToolStoreCollector() : null;
  const nextIndex = { n: 0, batch: 1 };
  const resolvedLinks = new Map<string, string>();
  const totals: BulkRunTotals = {
    rows: 0,
    events: 0,
    forensicKept: 0,
    superAppended: 0,
    superEvicted: undefined,
    batches: 0,
    tagged: 0,
    detections: 0,
    dropped: 0,
    inNeither: 0,
    belowFloor: 0,
    gateDemoted: 0,
  };

  sink.log(
    `[import] ${caseId} ${opts.label}: bulk path (${mode}), ${mb(source.bytes)} MB, ${stream.format}, batches of ${sink.batchRows} rows`,
    caseId,
  );

  // #4029: the labels are read for every batch, so one saved while the import runs grades the next one.
  const raiseRows = async (e: ForensicEvent[]) => (await sink.openAttackerRaise?.(caseId))?.(e) ?? e;
  const flush = async (rows: Row[], offset: number, extra?: ForensicEvent[]): Promise<void> => {
    const tb = performance.now();
    const batchIdByAggKey = new Map<string, string>();
    const out = await mapBatch(rows, vrCtx, opts, mode, nextIndex, stamp, batchIdByAggKey);
    let events = extra ? [...out.events, ...extra] : out.events;
    // #1530, in the same position the whole-file seam uses (routes/importSettle.ts): first-party
    // update traffic drops to Info BEFORE the tagger, so a tagger rule can still raise it and the
    // super-timeline receives the graded copy.
    events = downgradeFirstPartyEgress(events).events;
    events = downgradeGenericSysmonRegistry(events).events; // #1958, same position
    totals.detections += out.detections;
    totals.belowFloor += out.belowFloor;
    if (tagger && events.length) {
      const tagged = await tagger.apply(caseId, events, (ids) => noteRunTags(run, ids));
      events = tagged.events;
      totals.tagged += tagged.matched;
    }
    // #4054: after grading, before either write — both timelines take the same text.
    events = (await sink.openNamedLabel?.(caseId))?.(events) ?? events;
    let kept = 0;
    let inForensic: ReadonlySet<ForensicEvent> = new Set();
    if (mode === "forensic" && events.length && gate) {
      const room = forensicBudget - totals.forensicKept;
      const shown = await raiseRows(events); // #4029: gate and budget read the grade a label gives the row
      const ownOf = new Map(shown.map((e, i) => [e, events[i]]));
      const { kept: graded } = demoteBelowSeverity(shown, gate); // the demote pass's own cut
      totals.gateDemoted += events.length - graded.length;
      const keep = room > 0 ? graded.slice(0, room) : [];
      totals.dropped += graded.length - keep.length;
      // Asked BEFORE this batch writes anything (#2812): a refusal leaves the batch unwritten — in
      // neither timeline, so it evicts nothing from the super-timeline — and rolls the run back below.
      if (keep.length) {
        memoryCheck?.(totals.forensicKept + keep.length);
        kept = await sink.appendForensic(caseId, keep);
      }
      inForensic = new Set(keep.map((e) => ownOf.get(e) ?? e));
      toolStores?.observe(events, inForensic);
    }
    let superAdded = 0;
    const toSuper = events.slice(0, Math.max(0, superBudget - superOffered));
    superOffered += toSuper.length;
    totals.dropped += events.length - toSuper.length;
    totals.inNeither += events.slice(toSuper.length).filter((e) => !inForensic.has(e)).length;
    if (toSuper.length) {
      // #2816: held at the run's fence, so a rollback finds every row the case had before the run.
      const appended = await sink.appendSuper(caseId, toSuper, sink.commitSuperCap ? run.fence : undefined);
      superAdded = appended.retained;
      totals.superEvicted = mergeEvictions(totals.superEvicted, appended.evicted);
      sink.onSuperTimeline?.(caseId);
    }
    superAdded += await appendOverBudget(
      sink,
      caseId,
      out.overBudget,
      sink.commitSuperCap ? run.fence : undefined,
    );
    resolveBatchIocLinks(vrCtx.iocSink, batchIdByAggKey, resolvedLinks);
    compactIocLinks(vrCtx.iocSink, resolvedLinks);
    trimRankedIocSink(vrCtx.iocSink, vrCtx.iocRank, maxIocs); // the most severe rows' IOCs stay (#3432)
    const from = totals.rows + 1;
    totals.rows += out.rowsIn;
    totals.events += events.length;
    totals.forensicKept += kept;
    totals.superAppended += superAdded;
    totals.batches++;
    const rss = process.memoryUsage().rss;
    sink.log(
      `[import] ${caseId} ${opts.label}: batch ${totals.batches} rows ${from}–${totals.rows} → ${events.length} event(s); forensic +${kept}, super +${superAdded} (${Math.round(performance.now() - tb)} ms, rss ${mb(rss)} MB)`,
      caseId,
    );
    // Rows done over an estimate of rows total from the bytes consumed so far — refines each batch.
    const estimate =
      offset > 0 ? Math.max(totals.rows, Math.round((totals.rows * source.bytes) / offset)) : totals.rows;
    opts.onProgress?.(totals.rows, estimate);
  };

  // After the last batch: the kit rows the tool-folder check raised, through the same gate and cap.
  const releaseToolStores = async (raised: ForensicEvent[]): Promise<void> => {
    const { kept: graded } = demoteBelowSeverity(await raiseRows(raised), gate!);
    const keep = graded.slice(0, Math.max(0, forensicBudget - totals.forensicKept));
    totals.dropped += graded.length - keep.length;
    totals.gateDemoted -= graded.length;
    if (!keep.length) return;
    memoryCheck?.(totals.forensicKept + keep.length);
    totals.forensicKept += await sink.appendForensic(caseId, keep);
    sink.log(`[import] ${caseId} ${opts.label}: tool-folder check kept ${keep.length} more row(s)`, caseId);
  };

  let batch: Row[] = [];
  let lastOffset = 0;
  try {
    // Best-effort: a malformed file throws here first, but the mapping pass below hits the same row
    // and reports it with its batch context, rolling the run back as before — so this pass only
    // keeps what it learned and lets that pass be the one that fails.
    try {
      let seen = 0;
      // A scratch context for the process rows: the spawn ledger needs the MAPPED row (rule 2c reads
      // the rendered parent and command line), and mapping through the real context would count the
      // row's IOCs and host twice. Only process creations (#1500) and the Tools-tree script records
      // that prove a PowerShell runspace (#1555 — a system-Modules record in an EARLIER batch needs
      // that seed) are mapped here. It shares the real alias map, and the ledger also files every
      // claim under the record's own Computer, so a rename learned after a spawn was primed still
      // lets its children meet it.
      const scratch = { ...vrBulkInternals.newVrCtx(vr), aliases: vrCtx.aliases };
      for await (const item of evidence.rows) {
        const rows = prepareRows([item.row]);
        learnWholeFile(vrCtx, rows); // rename evidence and AI Agent Forensics shared host names (#2734)
        for (const row of rows)
          if (isCollectorEvidenceRow(row))
            vrCtx.lineage.prime(row, vrBulkInternals.mapRowToEvents(row, scratch).events);
        scratch.iocRankPending = []; // the scratch pass ranks nothing; do not hold its events (#3432)
        if (++seen % sink.batchRows === 0) {
          abortIfCancelled(opts.signal); // a file's evidence pass is a full read: Cancel stops it (#2705)
          await yieldToLoop();
        }
      }
    } catch (err) {
      if (isAbort(err)) throw err; // a cancel is never "reported by the mapping pass"
      /* anything else is reported by the mapping pass */
    }
    for await (const item of stream.rows) {
      batch.push(item.row);
      lastOffset = item.offset;
      if (batch.length >= sink.batchRows) {
        abortIfCancelled(opts.signal); // a throw here rolls back the batches already flushed
        await flush(batch, lastOffset);
        batch = [];
        await yieldToLoop();
      }
    }
    // The rename ledger's Info markers join the tail batch, as finalizeVrParse appends them last.
    const renameEvents = vrCtx.renames.events();
    const tail: ForensicEvent[] = [];
    if (renameEvents.length) {
      const { events } = aggregateEvents(renameEvents, {
        aggregate: false,
        maxEvents: Number.MAX_SAFE_INTEGER,
      });
      for (const e of events) {
        nextIndex.n++;
        const id =
          mode === "forensic" ? `${opts.idPrefix}e${nextIndex.n}` : `${opts.idPrefix}-e${nextIndex.n}`;
        tail.push(toForensicEvent(e, id, opts, stamp));
      }
    }
    abortIfCancelled(opts.signal);
    if (batch.length || tail.length) await flush(batch, source.bytes, tail);
    if (toolStores && gate) await releaseToolStores(toolStores.release());
  } catch (err) {
    // The batch that failed is the one after the last that flushed; `batch` holds its rows so far.
    const from = totals.rows + 1;
    const to = totals.rows + Math.max(batch.length, 1);
    await rollbackBulkRun(
      sink,
      caseId,
      opts.label,
      run,
      err,
      `at batch ${totals.batches + 1} (rows ${from}–${to})`,
    );
    throw err;
  }
  // Every step after the batches that comes before the commit point is inside a rollback scope of
  // its own (#3576): a failure there leaves the case as it was, and no run record is written.
  let result: Omit<BulkImportResult, "superEvicted" | "record">;
  let record: BulkRunSummary | undefined;
  try {
    opts.onProgress?.(totals.rows, totals.rows);
    recordBulkDebug(vr.debug, vrCtx, totals, mode);
    vr.debug?.observed(SUPER_WRITTEN_DIRECT, totals.superAppended);
    abortIfCancelled(opts.signal); // a Cancel during the tail batch or the last progress tick
    result = bulkResult(totals, vrCtx, resolvedLinks, stream.format, run);
    if (mode === "forensic") {
      // A forensic run's commit point is its caller's final merge, which writes the record.
      record = bulkRunSummary(opts.label, mode, totals, tagger, startedAt, nowIso());
      logBulkDone(sink, caseId, opts.label, totals, t0);
      if (totals.tagged > 0) sink.onTags?.(caseId);
    }
  } catch (err) {
    await rollbackBulkRun(sink, caseId, opts.label, run, err, "after the batches");
    throw err;
  }
  if (!record) {
    // A super-only run commits here (#2816). Past this point nothing can be rolled back to.
    release();
    const atCommit = await commitBulkSuperCap(sink, caseId, opts.label);
    forgetRunTags(run);
    if (atCommit?.count) totals.superEvicted = mergeEvictions(totals.superEvicted, atCommit);
    record = bulkRunSummary(opts.label, mode, totals, tagger, startedAt, nowIso());
    await afterCommit(sink, caseId, opts.label, "the closing log line", () =>
      logBulkDone(sink, caseId, opts.label, totals, t0),
    );
    if (totals.tagged > 0)
      await afterCommit(sink, caseId, opts.label, "the tags notice", () => sink.onTags?.(caseId));
    const summary = record;
    await afterCommit(sink, caseId, opts.label, "the run record", () => sink.recordRun?.(caseId, summary));
  }
  return { ...result, superEvicted: totals.superEvicted, record };
}

const nowIso = (): string => new Date().toISOString();

// What the run hands its caller, apart from the eviction total its commit may still add to.
function bulkResult(
  totals: BulkRunTotals,
  vrCtx: ReturnType<typeof vrBulkInternals.newVrCtx>,
  resolvedLinks: Map<string, string>,
  format: string,
  run: BulkRunHandle,
): Omit<BulkImportResult, "superEvicted" | "record"> {
  return {
    rows: totals.rows,
    events: totals.events,
    forensicKept: totals.forensicKept,
    superAppended: totals.superAppended,
    batches: totals.batches,
    dropped: totals.dropped,
    ...hostSummary(vrCtx.hostTally),
    hostRenames: mergeHostRenameRecords(vrCtx.aliases.records(), vrCtx.renames.records()),
    collectorHostnames: vrCtx.renames.collectorHostnames(),
    format,
    iocs: [...vrCtx.iocSink.values()].map((c) => {
      const ids = c.sourceAggKeys
        ? [...new Set(c.sourceAggKeys.map((k) => resolvedLinks.get(k)).filter((x): x is string => !!x))]
        : [];
      const { sourceAggKeys: _keys, ...rest } = c;
      return ids.length ? { ...rest, extractedFrom: ids.slice(0, MAX_EXTRACTED_FROM) } : rest;
    }),
    eventIdByAggKey: resolvedLinks,
    detections: totals.detections,
    run,
  };
}

/**
 * Forensic-mode entry, the drop-in for `importVelociraptor` on a large input. Holds the state lock
 * for the whole run (see runVelociraptorBulk), then records the import's IOCs and timeline note with
 * ONE small whole-state merge — the forensic table holds only graded rows now, so that load is small,
 * and the merge gives the appended rows the same post-merge passes (year re-anchor, correlation,
 * sort) every merged event gets.
 */
export async function importVelociraptorBulk(
  ctx: ImportContext,
  sink: BulkImportSink,
  caseId: string,
  input: string | BulkRowSource,
  opts: BulkImportOpts,
): Promise<InvestigationState | null> {
  return ctx.withStateLock(caseId, () =>
    withBulkSuperHold(sink, caseId, async (release) => {
      const result = await runVelociraptorBulk(sink, caseId, input, opts, "forensic");
      if (!result) return null;
      // The run's commit point (#1480): the appended rows are only kept once this merge has saved.
      // Building the import's record is inside it too (#3574): its validation failing is a failed
      // import like any other, and leaves the case as it was (#2816).
      let state: InvestigationState;
      try {
        const delta = deltaSchema.parse({
          findings: [],
          iocs: result.iocs.map((c, i) => ({
            id: `${opts.idPrefix}i${i + 1}`,
            type: c.type,
            value: c.value,
            ...(c.extractedFrom ? { extractedFrom: c.extractedFrom } : {}),
            ...(c.provenance ? { provenance: c.provenance } : {}), // "mentioned" survives into the case (#1555)
          })),
          mitreTechniques: [],
          forensicEvents: [],
          threadsOpened: [],
          threadsClosed: [],
          // The case's rename ledger grows through the same merge as every other import's (#1495).
          ...(result.hostRenames.length ? { hostRenames: result.hostRenames } : {}),
          ...(result.collectorHostnames.length ? { collectorHostnames: result.collectorHostnames } : {}),
          timelineNote:
            `Velociraptor import (${result.format}, bulk path: ${result.batches} batch(es) of ${sink.batchRows} rows): ` +
            `${result.events} event(s) from ${result.rows} row(s); ${result.forensicKept} kept in the forensic timeline, ` +
            `${result.superAppended} in the super-timeline` +
            (result.detections > 0 ? `, ${result.detections} detection(s)` : "") +
            (result.dropped > 0 ? `, ${result.dropped} graded row(s) omitted at the event cap` : "") +
            hostNote(result),
          summary: "",
        });
        abortIfCancelled(opts.signal);
        const at = { windowSequence: -1, timestamp: opts.importedAt, sourceScreenshots: [opts.label] };
        // Saved is committed (#3583): only a merge that did not save reaches the rollback below.
        state = await commitFinalMerge(sink, caseId, opts.label, (hooks) =>
          mergeAndSaveDelta(ctx, caseId, delta, at, hooks),
        );
      } catch (err) {
        if (err instanceof FinalMergeOutcomeUnknown) throw err; // rows kept, nothing committed after (#3583)
        await rollbackBulkRun(
          sink,
          caseId,
          opts.label,
          result.run,
          err,
          "after the batches, in the final merge",
        );
        throw err;
      }
      forgetRunTags(result.run);
      // Committed: the run record is written now, never for a run that rolled back (#3576).
      await afterCommit(sink, caseId, opts.label, "the run record", () =>
        sink.recordRun?.(caseId, result.record),
      );
      // The cap may now evict the earlier rows this run's appends held (#2816).
      release();
      const atCommit = await commitBulkSuperCap(sink, caseId, opts.label);
      if (atCommit?.count) {
        await afterCommit(sink, caseId, opts.label, "the cap report", () =>
          sink.log(
            `[import] ${caseId} ${opts.label}: the super-timeline cap dropped ${atCommit.count} older row(s) (${atCommit.setAside} set aside by a rule) now that the import is complete`,
            caseId,
          ),
        );
      }
      // The caller gets the state only, and its settle cannot see rows already gone: report them here.
      await afterCommit(sink, caseId, opts.label, "the eviction report", () =>
        reportBulkEviction(sink, caseId, opts, result, atCommit),
      );
      await afterCommit(sink, caseId, opts.label, "the final progress report", () => opts.onProgress?.(1, 1));
      return state;
    }),
  );
}
