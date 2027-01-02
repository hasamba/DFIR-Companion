// Streaming import of a large cloud export (#2303): M365 UAL / Entra, AWS CloudTrail and GCP /
// Azure Activity files of any size, read from the stored evidence file on disk — never as one
// string — in CLOUD_STREAM_BATCH_RECORDS-record batches.
//
//   pass 1 (preliminary, M365 only) — the whole-file lookups: the object-id → app-id resolver that
//            lets a later consent record name its API, and the mailbox-audit date order;
//   pass 2 — per batch: dedup → map → tagger pre-grade → output budget → write (cloudStreamBatch.ts);
//   end    — the bounded forensic delta (Critical/High individual, budgeted Medium, aggregates,
//            the whole-export summaries over the summary window, spray and MFA fatigue from the
//            sign-in store) is
//            merged once and then crosses the ordinary settle seam: dual-write → tag → demote.
//
// WHERE THE ROWS GO (ARCHITECTURE.md → "The forensic / super-timeline boundary"). Graded rows reach
// the forensic timeline — the only record the AI reads — through the delta. Info and Low rows are
// appended straight to the super-timeline (the importSandbox precedent) after the tagger's severity
// rules had their chance to raise them, so the AI never reads them and the tagger never misses
// them. Nothing here reads the super-timeline back.

import { SUPER_WRITTEN_DIRECT } from "../importMeta.js";
import { releaseIfNotLanded } from "./signInAttempt.js";
import { personSignInAttempt } from "./personSignInRows.js";
import { signInBatch } from "../authObservationStore.js";
import { randomUUID } from "node:crypto";
import { deltaSchema } from "../responseSchema.js";
import type { CanonicalEventEnvelope } from "../canonicalEvent.js";
import { emptyState, type InvestigationState, type Severity, type ForensicEvent } from "../stateTypes.js";
import type { CompiledRuleset } from "../taggerRules.js";
import { applySeverityFloor } from "../severityFloor.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import type { CloudCoverageDraft, CloudCoverageStore } from "../cloudCoverage.js";
import type { WeaknessFile } from "../awsAccountWeakness.js";
import { openCloudRecordStream, type CloudStreamStats } from "../cloudStreamReader.js";
import { createOutputBudget, defaultBudgets } from "../cloudOutputBudget.js";
import { createPreGrader, preGradeTimeoutNote } from "../cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../importPreGradeScope.js";
import { sigmaImportNote } from "../sigmaImportGrade.js";
import { undatedRowsNote } from "../m365ExportAdapters.js";
import { undatedTimeNote } from "../undatedTime.js";
import { superTimelineCap } from "../superTimelineCap.js";
import {
  buildCloudStreamDisclosure,
  describeCloudStreamDisclosure,
  type CloudStreamDisclosure,
} from "../cloudStreamDisclosure.js";
import {
  CLOUD_STREAM_BATCH_RECORDS,
  SUMMARY_RECORDS_MAX,
  SUPER_ROWS_PER_IMPORT_MAX,
} from "../cloudStreamLimits.js";
import { commitDelta, noteEmptyImport } from "./importState.js";
export { commitImportNote } from "./importState.js"; // a drop-folder batch's one note (#2540)
import type { ImportContext } from "./importContext.js";
import {
  memberProvenance,
  newAccumulator,
  processBatch,
  type BatchDeps,
  type StreamAccumulator,
} from "./cloudStreamBatch.js";
import {
  streamProvider,
  type Preliminary,
  type StreamKind,
  type StreamProvider,
} from "./cloudStreamProviders.js";
import { streamSprayRows } from "./cloudStreamSpray.js";
import { precursorPromotionNote, promoteCrossUploadPrecursors } from "./cloudPrecursorPromote.js";
import { signInPatternRows } from "./signInPatternRows.js";
import { reviewPatternRows } from "./patternRowSupportPass.js";
import { signInEpisodeId } from "./signInAfterFailuresRows.js";
import { resolveStreamIocLinks } from "./cloudStreamIocLinks.js";
import type { CoverageAccessUnknown } from "../cloudCoverage.js";

type Row = Record<string, unknown>;

export interface CloudStreamImportOptions {
  label: string;
  idPrefix: string;
  importedAt: string;
  minSeverity?: Severity;
  debug?: ImportDebugRecorder;
  onProgress?: (done: number, total: number) => void;
  /** The tagger's ruleset when its severity rules may change the forensic grade; null otherwise. */
  preGradeRules?: CompiledRuleset | null;
  /** Tag the rows written straight to the super-timeline (the settle tagger never sees them). */
  onSuperRows?: (rows: ForensicEvent[]) => Promise<void>;
  signal?: AbortSignal;
  /** #4071: a failed import's records could not be taken off the duplicate list: these batches. */
  onForgetFailed?: (batches: string[], reason: string) => void;
  /**
   * Build none of the provider's whole-export summaries (#2482): a live collection's page, whose
   * summaries the collection's summary step builds once over every page (cloudCollectionSummary.ts).
   * It skips the M365 spray rows too (#2493); MFA fatigue stays per page — its ids upsert.
   */
  skipSummaries?: boolean;
  /**
   * A live collection page's coverage group (#2538), `collection:<id>`: the pipeline folds the
   * page's coverage into that collection's one Cloud Coverage row. Unread by the import itself.
   */
  coverageGroup?: string;
  /** #3231: the page's permission check could not run — its coverage row reads "permission unknown". */
  coverageAccessUnknown?: CoverageAccessUnknown;
  /** A drop-folder batch's hooks (#2540): see CloudBatchHooks. */
  batch?: CloudBatchHooks;
  /** Test seams; production uses the named constants. */
  batchRecords?: number;
  summaryRecords?: number;
  iocsMax?: number;
}

/**
 * What a drop-folder batch (#2540, composition/importIngestBatch.ts) takes over from each file's
 * import, so the batch can do it once: an EMPTY file's case-timeline note (nothing is merged for
 * it), the coverage and weakness drafts (pipeline.ts), and the super rows' tagging (the logged
 * runner). `deltaRows` reports an upper bound on the forensic rows the file merges, which the batch
 * counts against the super-timeline's room until its one settle dual-writes them.
 */
export interface CloudBatchHooks {
  emptyNote(note: { records: number; detail: string }): void;
  deltaRows(rows: number): void;
  /** The drafts as `CloudCoverageStore.record()` would take them, and the store they were bound for. */
  folds(
    coverage: CloudCoverageDraft[],
    weaknesses: WeaknessFile | undefined,
    store: CloudCoverageStore | undefined,
  ): void;
  superRows(rows: ForensicEvent[]): Promise<void>;
}

export interface CloudStreamImportResult {
  /**
   * The case after the import's merge. An empty file of a drop-folder batch merges nothing (#2540):
   * its state is then a placeholder (`emptyState`) that no batch caller reads.
   */
  state: InvestigationState;
  coverage: CloudCoverageDraft[];
  /** CloudTrail only (#2560): the file's account-weakness draft, folded per case by the pipeline. */
  weaknesses?: WeaknessFile;
  disclosure: CloudStreamDisclosure;
}

function abortIfCancelled(signal?: AbortSignal): void {
  if (!signal?.aborted) return;
  const err = new Error("import cancelled");
  err.name = "AbortError";
  throw err;
}

/** Each batch of raw records from the file, with the file index of its first record. */
async function* batches(
  path: string,
  provider: StreamProvider,
  size: number,
  onStats: (s: () => CloudStreamStats) => void,
): AsyncGenerator<{ raw: Row[]; base: number }> {
  const stream = await openCloudRecordStream(path, { adapt: provider.csvAdapt });
  onStats(stream.stats);
  let raw: Row[] = [];
  let base = 0;
  for await (const rec of stream.records) {
    raw.push(rec);
    if (raw.length >= size) {
      yield { raw, base };
      base += raw.length;
      raw = [];
    }
  }
  if (raw.length) yield { raw, base };
}

async function preliminaryPass(
  path: string,
  provider: StreamProvider,
  size: number,
  seed: Preliminary,
  signal?: AbortSignal,
): Promise<Preliminary> {
  if (!provider.preliminary) return seed;
  const learner = provider.preliminary(seed);
  if (!learner.add) return learner.finish(); // per-import state only: nothing to learn in a first pass
  for await (const { raw } of batches(path, provider, size, () => {})) {
    abortIfCancelled(signal);
    learner.add(raw);
  }
  return learner.finish();
}

/** Rows this import may write to the super-timeline: its budget, within the case store's room. */
async function superRoom(ctx: ImportContext, caseId: string): Promise<number> {
  const store = ctx.opts.superTimelineStore;
  if (!store) return 0;
  const cap = superTimelineCap();
  const { rows } = await store.meta(caseId);
  return Math.max(0, Math.min(SUPER_ROWS_PER_IMPORT_MAX, cap - rows));
}

export async function importCloudFile(
  ctx: ImportContext,
  caseId: string,
  kind: StreamKind,
  path: string,
  opts: CloudStreamImportOptions,
): Promise<CloudStreamImportResult> {
  const provider = streamProvider(kind);
  const size = opts.batchRecords ?? CLOUD_STREAM_BATCH_RECORDS;
  const windowMax = opts.skipSummaries ? 0 : (opts.summaryRecords ?? SUMMARY_RECORDS_MAX);
  const acc = newAccumulator(windowMax, opts.iocsMax);
  const ledgerBatch = `${opts.idPrefix}.${randomUUID().slice(0, 8)}`;
  const signIns = signInBatch(ledgerBatch);
  const people = personSignInAttempt(ctx, caseId, { label: opts.label, idPrefix: ledgerBatch });
  try {
    // What the provider reads of the case first (App Gateway's WAF join seed, #3718): forensic only.
    const seed = provider.seed ? await provider.seed(ctx.opts.stateStore, caseId) : {};
    const pre = await preliminaryPass(path, provider, size, seed, opts.signal);
    const budget = createOutputBudget({
      budgets: defaultBudgets(await superRoom(ctx, caseId)),
      provenance: ctx.opts.cloudRecordStore ? memberProvenance(opts.idPrefix, acc) : undefined,
      minSeverity: opts.minSeverity,
    });
    const deps: BatchDeps = {
      ctx,
      caseId,
      provider,
      pre,
      budget,
      grader: createPreGrader(opts.preGradeRules ?? null),
      sigma: ctx.opts.sigmaGrader?.snapshot(),
      ledgerBatch,
      signInBatch: signIns,
      people,
      opts,
    };
    let stats: () => CloudStreamStats = () => {
      throw new Error("stream not opened");
    };
    for await (const { raw, base } of batches(path, provider, size, (s) => (stats = s))) {
      abortIfCancelled(opts.signal);
      await processBatch(raw, base, deps, acc);
      const s = stats();
      opts.onProgress?.(s.records, s.records + 1); // the total is unknown until the last record
    }
    const result = await finish(ctx, caseId, provider, pre, deps, acc, stats(), opts);
    // A pure re-upload adds nothing, so it holds no sign-ins either (#4063).
    if (!acc.addedRecords) await ctx.opts.authObservationStore?.release(caseId, signIns);
    await people.landed(); // kept even for a pure re-upload: it fills an older case (#4386)
    return result;
  } catch (err) {
    // A failed or cancelled import leaves none of its records "seen" (cloudStreamBatch.ts).
    if (acc.committed)
      await ctx.opts.cloudRecordStore
        ?.forgetFailedAttempt(caseId, [ledgerBatch])
        .catch((e: unknown) => opts.onForgetFailed?.([ledgerBatch], (e as Error)?.message ?? String(e)));
    await releaseIfNotLanded(ctx, caseId, opts.label, signIns);
    await people.failed();
    throw err;
  }
}

/**
 * The whole-file path's sourceArtifactHash on every canonical row of the delta (#2337), so a Sigma
 * re-grade can tell a stored file that changed since the import. The reader computes it over the
 * decoded text exactly as the whole-file importers do; it also replaces the hash of "" that a
 * summary built from records (no text) carries. Info/Low rows written to the super-timeline per
 * batch are not stamped: they are written before the last record is read and the hash exists.
 */
function withArtifactHash<T extends { canonical?: CanonicalEventEnvelope }>(
  events: readonly T[],
  hash: string,
): T[] {
  if (!hash) return [...events];
  return events.map((e) =>
    e.canonical
      ? {
          ...e,
          canonical: { ...e.canonical, evidence: { ...e.canonical.evidence, sourceArtifactHash: hash } },
        }
      : e,
  );
}

async function finish(
  ctx: ImportContext,
  caseId: string,
  provider: StreamProvider,
  pre: Preliminary,
  deps: BatchDeps,
  acc: StreamAccumulator,
  stats: CloudStreamStats,
  opts: CloudStreamImportOptions,
): Promise<CloudStreamImportResult> {
  const budgeted = deps.budget.finish();
  // The budget reports the records of an Azure command only now (#4136), after the last batch's flush.
  if (acc.members.length) await ctx.opts.cloudRecordStore?.recordMembers(caseId, acc.members);
  acc.members = [];
  const output = budgeted.disclosure;
  // The provider's last word on its own groups (App Gateway's join blocks, #3718).
  const finished = (await provider.finishEvents?.([...budgeted.individual, ...budgeted.aggregates], pre)) ?? {
    events: [...budgeted.individual, ...budgeted.aggregates],
    clauses: [],
  };
  // Graded by the tagger's rules before the severity floor below, as a whole-file import grades them.
  const summaries = acc.window.length
    ? await runInImportPreGrade(deps.grader, async () => provider.summaries(acc.window, pre))
    : [];
  const spray =
    provider.kind === "m365" && acc.observations.appended && !opts.skipSummaries
      ? await streamSprayRows(ctx, caseId, opts.idPrefix, acc.observations.earliest)
      : { events: [], truncated: false };
  // The stored-sign-in passes across every batch of this import and earlier imports.
  const signIn =
    provider.kind === "m365"
      ? await signInPatternRows(ctx, caseId, opts.idPrefix, {
          own: [],
          stated: acc.namedLocations,
          people: deps.people.evidence(),
          span: acc.observations.appended
            ? { earliest: acc.observations.earliest, latest: acc.observations.latest }
            : null,
        })
      : { fatigue: [], skips: [], takeover: [], dormant: [], dormantNote: "", cut: [] };
  const derived = [
    ...summaries,
    ...spray.events,
    ...signIn.fatigue,
    ...signIn.skips,
    ...signIn.takeover,
    ...signIn.dormant,
  ];
  const events = [...finished.events, ...applySeverityFloor(derived, opts.minSeverity)];
  const disclosure = buildCloudStreamDisclosure({
    kind: provider.kind,
    format: stats.format,
    gzip: stats.gzip,
    bytesRead: stats.bytesRead,
    bytesDecoded: stats.bytesDecoded,
    records: stats.records,
    duplicates: acc.duplicates,
    conflicts: acc.conflicts,
    unmapped: acc.unmapped,
    repairs: stats.repairs,
    oversizeSkipped: stats.oversizeSkipped,
    preGradeRaised: acc.preGradeRaised,
    output,
    superWritten: acc.superWritten,
    superEvicted: acc.superEvicted,
    iocsDropped: acc.iocsDropped,
    iocsMax: acc.iocsMax,
    summaryWindow: {
      max: acc.windowMax,
      records: acc.window.length,
      truncated: !opts.skipSummaries && stats.records > acc.windowMax,
    },
    sprayHistoryTruncated: spray.truncated,
    signInCut: signIn.cut,
  });
  opts.debug?.observed(SUPER_WRITTEN_DIRECT, acc.superWritten); // rows no settle sees
  const coverage = acc.coverage.map((d) => ({ ...d, uploadId: stats.textHash || d.uploadId }));
  const dormantNote = signIn.dormantNote ? [signIn.dormantNote] : [];
  const clauses = [...describeCloudStreamDisclosure(disclosure), ...finished.clauses, ...dormantNote];
  // Day/month-order rows (M365) and rows with an unreadable time (#3806) are separate counts.
  const undated = undatedRowsNote(provider.undated?.(pre)) + undatedTimeNote(acc.undatedTimes);
  // An upload whose only output is principal names (#2490) still saves them.
  // A CloudTrail recovery check now a precursor — this import's own super rows included (#2563).
  const promoted = await promoteCrossUploadPrecursors(
    { superTimeline: ctx.opts.superTimelineStore, forensic: ctx.opts.stateStore },
    caseId,
    acc.precursors,
  );
  // #4048: judged after this import's rows are in — a streamed import keeps no sign-ins of its own.
  const read = { signInObservations: acc.observations.appended, namedLocations: acc.namedLocations };
  if (
    !events.length &&
    !promoted.events.length &&
    !acc.iocs.size &&
    !acc.principalNames.length &&
    !acc.namedLocations.length
  ) {
    await reviewPatternRows(ctx, caseId, read);
    const detail = [...clauses, undated.slice(2)].filter(Boolean).join("; ");
    if (opts.batch) {
      opts.debug?.counts({ total: stats.records, kept: 0 });
      opts.debug?.observed("no_events");
      opts.batch.emptyNote({ records: stats.records, detail });
      return { state: emptyState(caseId), coverage, disclosure, weaknesses: acc.weaknesses };
    }
    opts.debug?.counts({ total: stats.records, kept: acc.superWritten }); // rows only in the super-timeline
    const state = await noteEmptyImport(ctx, caseId, opts, provider.source, stats.records, detail);
    return { state, coverage, disclosure, weaknesses: acc.weaknesses };
  }
  const format = [...acc.formats].join("+") || stats.format;
  opts.debug?.counts({ total: stats.records, kept: events.length || acc.superWritten }); // the import's row count (#2790)
  const forensicEvents = withArtifactHash(events, stats.textHash).map((e, i) => ({
    ...e,
    id: signInEpisodeId(e) ?? `${opts.idPrefix}e${i + 1}`, // stable ids (#2306, #4011)
    sources: e.sources?.length ? e.sources : [provider.source],
  }));
  // Each IOC links to the forensic rows that produced it, as the whole-file path does (#2543).
  const iocs = resolveStreamIocLinks([...acc.iocs.values()], forensicEvents);
  const delta = deltaSchema.parse({
    findings: [],
    iocs: iocs.map((c, i) => ({
      id: `${opts.idPrefix}i${i + 1}`,
      type: c.type,
      value: c.value,
      ...(c.note ? { note: c.note } : {}),
      ...(c.extractedFrom ? { extractedFrom: c.extractedFrom } : {}),
    })),
    mitreTechniques: [],
    forensicEvents: [...forensicEvents, ...promoted.events],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote:
      `${provider.source} import (${format}): ${events.length} event(s) from ${stats.records} record(s), ${acc.iocs.size} IOC(s)` +
      sigmaImportNote(deps.sigma, acc.sigmaRows) +
      preGradeTimeoutNote(deps.grader) +
      `; ${clauses.join("; ")}` +
      undated +
      precursorPromotionNote(promoted),
    summary: "",
    ...(acc.principalNames.length ? { principalNames: acc.principalNames } : {}),
    ...(acc.namedLocations.length ? { namedLocations: acc.namedLocations } : {}),
  });
  opts.batch?.deltaRows(forensicEvents.length + promoted.events.length);
  // commitDelta checks the signal INSIDE the lock: a cancel that lands while the import waits for
  // the case (behind another write) merges nothing, and the caller's cleanup deactivates the ledger.
  const state = await commitDelta(ctx, caseId, delta, {
    label: opts.label,
    importedAt: opts.importedAt,
    onProgress: opts.onProgress,
    signal: opts.signal,
  });
  await reviewPatternRows(ctx, caseId, read);
  return { state, coverage, disclosure, weaknesses: acc.weaknesses };
}
