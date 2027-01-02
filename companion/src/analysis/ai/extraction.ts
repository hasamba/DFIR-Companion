import { restateAiReadingRows } from "../aiPartnerRestate.js";
import type { PatternCopyStore } from "../patternRowRestate.js";
import type { AIProvider, AnalyzeImage, ProviderError } from "../../providers/provider.js";
import { withTransientRetry } from "./extractionRetry.js";
import type { CaptureMetadata } from "../../types.js";
import { chunkToCsvText, parseCsv } from "../csvImport.js";
import { foldedIntoImported, withAiExtraction, withoutStoredRowUpdates } from "../aiRows.js";
import { lastImportEventSequence } from "../importResume.js";
import {
  fingerprintItems,
  IMPORT_ITEM_CURSOR_FORMAT,
  resumeOffset,
  type ImportItemCursor,
} from "../importItemCursor.js";
import { aggregateLogLines, type AggregateStats } from "../logAggregate.js";
import { parseLogLines } from "../logImport.js";
import { textKeyLines } from "../keyRows.js";
import { isSecureScoreCsv, SECURE_SCORE_ARTIFACT } from "../postureRows.js";
import { batchByBudget, estimateTokens, remainingBudget } from "../promptBudget.js";
import { deltaSchema, stripAiExtractedFrom } from "../responseSchema.js";
import { applySeverityFloor } from "../severityFloor.js";
import { mergeDelta, type WindowContext } from "../stateMerge.js";
import type { InvestigationState, Severity } from "../stateTypes.js";
import { tagNaiveAsUtc } from "../naiveTimestamp.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { buildStateSummary, summarizedEventIds } from "../summary.js";
import { detectTool } from "../toolDetect.js";
import { getCsvPrompt, getLogPrompt, getSystemPrompt } from "./prompts/index.js";
import { type AiCallContext } from "./aiContext.js";
import { renumberScreenshotEvents } from "./screenshotEventIds.js";
import {
  presidioPreScan,
  presidioPreScanHeld,
  type PresidioCoverage,
  type ProviderCallContext,
} from "./providerCall.js";
import { anonRevision } from "../anonRevision.js";
import { caseMasker } from "./maskRequest.js";
import { presidioEnabledFor } from "./presidioScan.js";
import { activeAiPreview, noteAiPreviewPreScan } from "./aiPreviewScope.js";
import { presidioOutcome } from "./aiPreviewCall.js";
import { toReadableAiError } from "./aiReplyUnreadable.js";
import { fenceEvidence, withEvidenceRule } from "./evidenceRule.js";

/**
 * The three AI EXTRACTION calls (#418): screenshots, CSV rows, log lines → forensic events.
 *
 * Moved from AnalysisPipeline (see ai/caseReports.ts for the pattern). These are the other half of
 * ingest: `analysis/ingest/` holds the ~36 DETERMINISTIC importers, which parse a known format and
 * need no model at all. These three are what is left when the format is not known in advance — a
 * screenshot of someone else's console, an arbitrary CSV export, a log nobody wrote a parser for.
 * They produce the SAME delta the deterministic importers do, and like them they produce only
 * events and IOCs: findings, techniques and the attacker path come afterwards from synthesize().
 *
 * All three hold the state lock across their whole batch loop, and all three pre-scan the entire
 * payload for Presidio once up front rather than per batch — one approval round trip per import.
 */

/** What an extraction call needs: the AI-call seam, the gate's own context, and the merge path. */
export interface ExtractionContext extends AiCallContext, ProviderCallContext {
  readonly opts: AiCallContext["opts"] &
    ProviderCallContext["opts"] & {
      provider?: AIProvider;
      imageLoader: (caseId: string, screenshotFile: string) => Promise<AnalyzeImage>;
      onState?: (state: InvestigationState) => void;
      superTimelineStore?: Partial<PatternCopyStore>; // written only, for the #4077 note
    };
  /** Required here: the provider-call gate logs (AiCallContext leaves it optional for test contexts). */
  readonly log: ProviderCallContext["log"];
  /** Serialise the load→merge→save critical section per case. Never nest for the same caseId. */
  withStateLock<T>(caseId: string, fn: () => Promise<T>): Promise<T>;
  /** mergeDelta plus the case's analyst IOC-merge aliases (#82). */
  mergeWithAliases(
    state: InvestigationState,
    delta: Parameters<typeof mergeDelta>[1],
    ctx: WindowContext,
  ): Promise<InvestigationState>;
  /** Side channel for analyzeLog's distinct-template cap; null clears a previous run's warning. */
  recordImportTruncation(caseId: string, stats: AggregateStats | null, file: string): void;
}

/** Options common to the two file-import extractions; each adds its own batch-size knob. */
interface ImportExtractionOptions {
  label: string; // evidence label shown as the event source (stored filename)
  idPrefix: string; // unique per import (e.g. "m3") so event ids never collide
  importedAt: string; // ISO time used for timeline/firstSeen context
  minSeverity?: Severity; // gate-aware import floor (unified Import button) — see applySeverityFloor
  /** `cursor` is where to resume after this batch (#3293); the job checkpoint stores it. */
  onProgress?: (done: number, total: number, cursor?: ImportItemCursor) => void | Promise<void>;
  signal?: AbortSignal; // #225: analyst cancel — aborts the in-flight AI call + stops between batches
  startBatch?: number; // legacy resume (a job saved before #3293): a batch number in a fresh plan
  resumeFrom?: ImportItemCursor; // #3293: resume at this item offset; wins over startBatch
  debug?: ImportDebugRecorder; // #1736 — rows in, events out; a failed batch throws, so no skip code
}

/**
 * `loadImage` defaults to the case's own image loader. "Preview what the AI will see" (#2515) passes
 * one that returns the image the analyst chose, so the preview runs this same function on a file that
 * is not in the case.
 */
export async function analyzeWindow(
  ctx: ExtractionContext,
  caseId: string,
  captures: CaptureMetadata[],
  loadImage: ExtractionContext["opts"]["imageLoader"] = ctx.opts.imageLoader,
): Promise<InvestigationState> {
  const provider = ctx.requireProvider("screenshot analysis");
  const candidates = captures.filter((c) => !c.isDuplicate);
  if (candidates.length === 0) return ctx.opts.stateStore.load(caseId);

  return ctx.withStateLock(caseId, async () => {
    const state = await ctx.opts.stateStore.load(caseId);
    const { analyzable, images } = await loadWindowImages(ctx, caseId, candidates, loadImage);
    const userPrompt = buildScreenshotPrompt(state, analyzable);

    const backoffMs = ctx.opts.backoffMs ?? 500;
    // #2248: a 429 or a timeout is retried here, for screenshots only — see extractionRetry.ts.
    const delta = await withTransientRetry(
      () =>
        ctx.withRetry(
          caseId,
          "extract",
          async () => {
            const parsed = await ctx.analyzeRestored(
              caseId,
              state,
              provider,
              { systemPrompt: getSystemPrompt(), userPrompt, images },
              "extract",
            );
            return stripAiExtractedFrom(deltaSchema.parse(parsed));
          },
          ctx.opts.retries ?? 3,
          backoffMs,
        ),
      backoffMs,
      (err) => {
        ctx.log.warn(`AI call [extract] transient ${(err as ProviderError).kind} — retrying the window`, {
          caseId,
        });
        ctx.recordRetry?.(caseId, "extract", err);
      },
    ).catch((err: unknown) => {
      // #2495: a reply still in the wrong shape reaches the AI pill as one plain sentence.
      throw toReadableAiError(err, ctx.log, caseId, "extract");
    });

    const last = analyzable[analyzable.length - 1];
    // Renumber model-chosen event ids like the CSV/log path below does (#2175): a reused id would
    // otherwise overwrite an unrelated stored event. Only ids shown to this window may extend by id.
    const ided = renumberScreenshotEvents(
      delta,
      state.forensicTimeline,
      summarizedEventIds(state),
      `s${last.sequenceNumber}`,
    );
    // #4064: after renumbering, an id that still names a stored row is an update of that row.
    const { delta: allowed, refused } = withoutStoredRowUpdates(ided, state.forensicTimeline, "screenshot");
    // A count only: the text in a refused row is whatever the model wrote.
    if (refused)
      ctx.log.warn(`[extract] ignored ${refused} change(s) to timeline rows screenshots did not create`, {
        caseId,
      });
    const tagged = withAiExtraction(tagScreenshotSources(allowed, analyzable), "screenshot");
    const next = await ctx.mergeWithAliases(state, tagged, {
      windowSequence: last.sequenceNumber,
      timestamp: last.timestamp,
      sourceScreenshots: analyzable.map((c) => c.screenshotFile),
    });
    const folded = foldedIntoImported(tagged, next);
    if (folded)
      ctx.log.warn(`[extract] ${folded} row(s) matched imported rows and changed none of their content`, {
        caseId,
      });
    await ctx.opts.stateStore.save(next);
    const copies = ctx.opts.superTimelineStore; // #4077: a rule may have raised a stored row
    await restateAiReadingRows(copies, caseId, next.forensicTimeline, state.forensicTimeline);
    ctx.opts.onState?.(next);
    return next;
  });
}

/**
 * Load a window's screenshots, skipping any that cannot be read (#2251).
 *
 * imageLoader throws for a missing file or a refused cross-case link. With Promise.all one such
 * image failed the whole window and took the good screenshots down with it. Now each failure is
 * logged (case id, sequence number and reason — never image content) and the rest are analyzed.
 * The skipped capture is not re-queued: the same bytes fail the same way, so it counts as handled.
 * Only a window where nothing loads throws, so the caller's failed-window path still sees it.
 */
async function loadWindowImages(
  ctx: ExtractionContext,
  caseId: string,
  candidates: CaptureMetadata[],
  loadImage: ExtractionContext["opts"]["imageLoader"],
): Promise<{ analyzable: CaptureMetadata[]; images: AnalyzeImage[] }> {
  const results = await Promise.allSettled(candidates.map((c) => loadImage(caseId, c.screenshotFile)));
  const analyzable: CaptureMetadata[] = [];
  const images: AnalyzeImage[] = [];
  results.forEach((result, i) => {
    if (result.status === "fulfilled") {
      analyzable.push(candidates[i]);
      images.push(result.value);
    } else {
      const reason = result.reason instanceof Error ? result.reason.message : String(result.reason);
      ctx.log.warn(
        `[extract] skipped screenshot seq ${candidates[i].sequenceNumber}: image could not be loaded: ${reason}`,
        { caseId },
      );
    }
  });
  if (analyzable.length === 0) {
    const first = results.find((r): r is PromiseRejectedResult => r.status === "rejected");
    throw first?.reason instanceof Error
      ? first.reason
      : new Error("no screenshot in the window could be loaded");
  }
  return { analyzable, images };
}

/**
 * The screenshot batch, as prompt text.
 *
 * The capture time is deliberately NOT put on these lines — the model would otherwise copy it into
 * forensicEvents instead of reading the artifact's own timestamp column shown in the image.
 */
function buildScreenshotPrompt(state: InvestigationState, analyzable: CaptureMetadata[]): string {
  const contextLines = analyzable
    .map((c) => `Screenshot ${c.screenshotFile} — ${c.tabTitle} (${c.url})`)
    .join("\n");
  return (
    `${buildStateSummary(state)}\n\nNEW SCREENSHOTS (read each artifact's OWN timestamp column ` +
    `for event times — do not use any capture/current time):\n${fenceEvidence("screenshots", contextLines)}\n\n` +
    `Return the JSON delta.`
  );
}

/**
 * Tag each event's source for correlation/corroboration: detect the real tool from the captured tab
 * titles (e.g. "Velociraptor", "CrowdStrike Falcon"), else the generic "screenshot".
 */
function tagScreenshotSources<
  D extends { forensicEvents?: { sources?: string[]; sharingMarking?: unknown }[] },
>(delta: D, analyzable: CaptureMetadata[]): D {
  const winSource = detectTool(analyzable.map((c) => c.tabTitle).join(" ")) ?? "screenshot";
  return {
    ...delta,
    forensicEvents: (delta.forensicEvents ?? []).map((e) => ({
      ...e,
      sources: e.sources?.length ? e.sources : [winSource],
      // Never emitted by the model — see the CSV/log extraction path's own identical comment
      // (#933 item 21): a fabricated GREEN/CLEAR here would silently clear the analyst-
      // confirmation requirement an unmarked/unrecognized screenshot event already carries.
      sharingMarking: undefined,
    })),
  };
}

/**
 * What differs between the CSV and log imports (#453). Everything NOT here is shared, and lives in
 * `runBatchedImport` below.
 *
 * The two used to be 100+ lines each and ~85% identical, which is how they drifted: the log path
 * reserves 96 tokens of prompt overhead and the CSV path 64 plus a header row, for no reason anyone
 * recorded. Making the difference a parameter means the next divergence has to be typed out here,
 * where it is visible, rather than appearing as a diff between two long functions nobody diffs.
 */
interface ImportExtractionSpec<T> {
  /** The retry/telemetry kind AND the analyzeRestored call kind — always the same string. */
  kind: "csv" | "log";
  /**
   * A RESOLVER, not a string. `DFIR_AI_{CSV,LOG}_PROMPT_FILE` is documented as "re-read on each AI
   * call", and this loop makes one call per batch per attempt — so resolving once up front would
   * pin a whole multi-batch import to whatever the file said when it started.
   */
  resolveSystemPrompt: () => string;
  /** Fallback event source when `detectTool(label)` finds nothing. */
  defaultSource: string;
  /** The raw payload, pre-scanned once alongside the state summary. */
  payloadText: string;
  /** Every item (CSV row / log pattern) of the import, in order. */
  items: readonly T[];
  /** Set when the file is a configuration-posture export (#4042): its rows are marked, not concluded on. */
  postureArtifact?: string;
  /** A fingerprint of the whole item list; a resume whose list differs is refused (#3293). */
  fingerprint: string;
  /** Split items into batches. Takes the loaded state because the summary is prompt overhead. */
  planBatches(state: InvestigationState, items: readonly T[]): T[][];
  buildPrompt(state: InvestigationState, batch: T[], index: number, total: number): string;
}

/**
 * Scan the WHOLE import once, up front, instead of letting the per-batch loop hit presidioGate
 * repeatedly (which would stall-approve-restart on a large CSV with names scattered through it).
 * One approval round trip per import, not one per batch.
 *
 * The scan covers the STATE SUMMARY as well as the payload, because every batch prompt is
 * `buildStateSummary(state) + chunk` and every batch passes skipPresidioGate=true. Scanning the
 * payload alone left the summary — finding titles and descriptions, open threads, the last 12
 * forensic events and every known IOC value, all RESTORED to real values — reaching the provider
 * having never been seen by Presidio: a fail-OPEN in a layer whose contract is fail-closed.
 */
async function preScanWholeImport(
  ctx: ExtractionContext,
  caseId: string,
  state: InvestigationState,
  payloadText: string,
  keyLines: readonly string[],
): Promise<PresidioCoverage> {
  if (!ctx.opts.presidio) return true; // no Presidio layer: the per-batch gate is a no-op anyway
  // #1840: read BEFORE the lists load. A batch skips its own gate only while this revision is
  // still current; after an entity or settings change the batch is gated itself.
  const revision = anonRevision(caseId);
  const masker = await caseMasker(ctx, caseId, state, undefined, undefined, undefined, [], keyLines);
  const { known, anon, control } = masker;
  if (!known || !anon) return revision;
  const text = `${buildStateSummary(state)}\n${payloadText}`;
  if (activeAiPreview()) {
    // "Preview what the AI will see" (#2515): the same whole-import question, nothing saved. The batch
    // capture reports it while this revision is current (aiPreviewCall.ts).
    noteAiPreviewPreScan(
      revision,
      presidioEnabledFor(control)
        ? await presidioOutcome(() => presidioPreScanHeld(ctx, caseId, text, known, anon, control))
        : { state: "off", held: [] },
    );
    return revision;
  }
  await presidioPreScan(ctx, caseId, text, known, anon, control);
  return revision;
}

/**
 * One batch's model call. It passes the pre-scan's coverage because `preScanWholeImport` already
 * covered this whole payload — that coverage and the pre-scan are a pair, and neither is safe
 * without the other. The coverage is a revision, so it lapses when the anonymization changes (#1840).
 */
async function extractBatch<T>(
  ctx: ExtractionContext,
  caseId: string,
  state: InvestigationState,
  provider: AIProvider,
  opts: ImportExtractionOptions,
  spec: ImportExtractionSpec<T>,
  userPrompt: string,
  coverage: PresidioCoverage,
  maskKeyLines: readonly string[],
): Promise<ReturnType<typeof stripAiExtractedFrom>> {
  const parsed = await ctx.analyzeRestored(
    caseId,
    state,
    provider,
    {
      systemPrompt: spec.resolveSystemPrompt(),
      userPrompt,
      images: [],
      maskKeyLines,
      ...(opts.signal ? { signal: opts.signal } : {}),
    },
    spec.kind,
    coverage,
  );
  return stripAiExtractedFrom(deltaSchema.parse(parsed));
}

/**
 * Every 4-digit year that literally appears in an import's raw text.
 *
 * This is how an AI-extracted event's year is judged RECORDED or GUESSED (#739). The model must emit
 * a full timestamp whichever kind of source it read, so its output alone says nothing; the source
 * does. A year the file never mentions cannot have been read out of it — a BSD syslog line or a bare
 * `12:00:48` CSV cell dated by the model is exactly that case, and it is the one the year-clamp
 * exists for.
 *
 * The test is deliberately ASYMMETRIC. A year present in the file is treated as recorded even if the
 * match was really a port number or an id, so the failure mode is a stray the clamp declines to fix —
 * never a real timestamp the clamp silently rewrites. Under-clamping is recoverable; overwriting
 * evidence is not.
 */
function yearsPresentIn(text: string): Set<string> {
  return new Set(text.match(/\b(?:19|20)\d{2}\b/g) ?? []);
}

/**
 * The UTC year of an ISO timestamp as a bare string, or "" when it does not parse.
 *
 * deltaSchema already tagged a naive model stamp as UTC (#757), so the parse below is
 * zone-independent for every caller in this file. Tagging again costs nothing and keeps the function
 * correct on its own terms: judging a year through a zone-aware parse is what let a UTC+2 server read
 * "2026-01-01T00:30:00" as 2025 and mark a RECORDED year as guessed.
 */
function yearStringOf(timestamp: string): string {
  const ms = Date.parse(tagNaiveAsUtc(timestamp));
  return Number.isNaN(ms) ? "" : String(new Date(ms).getUTCFullYear());
}

/**
 * The shared import shape: hold the state lock across the whole batch loop, pre-scan once, then for
 * each batch call the model, renumber the events it returned, merge and persist.
 *
 * The lock spans every batch deliberately — a concurrent import merging into the same case between
 * two batches would renumber against a timeline this loop has already read.
 */
async function runBatchedImport<T>(
  ctx: ExtractionContext,
  caseId: string,
  provider: AIProvider,
  opts: ImportExtractionOptions,
  spec: ImportExtractionSpec<T>,
): Promise<InvestigationState> {
  // #3293: refuse a mismatched resume before any pre-scan, AI call or save.
  const offset = opts.resumeFrom
    ? resumeOffset(opts.resumeFrom, spec.items.length, spec.fingerprint)
    : undefined;
  return ctx.withStateLock(caseId, async () => {
    let state = await ctx.opts.stateStore.load(caseId);
    let evSeq = lastImportEventSequence(state.forensicTimeline, opts.idPrefix);
    // Scanned once for the whole payload, not per batch: the question is whether the SOURCE names a
    // year anywhere, and a batch boundary is an artifact of the token budget, not of the evidence.
    const sourceYears = yearsPresentIn(spec.payloadText);
    // #4284: from the whole file, because a batch can hold the lines of a key without its BEGIN line.
    const keyLines = textKeyLines(spec.payloadText);
    const coverage = await preScanWholeImport(ctx, caseId, state, spec.payloadText, keyLines);
    // A cursor resume re-plans only the items left, so the current budget can move the remaining
    // boundaries freely; the legacy path re-plans everything and trusts the batch number.
    const batches = spec.planBatches(state, offset === undefined ? spec.items : spec.items.slice(offset));
    const batchBase = offset === undefined ? 0 : (opts.resumeFrom?.batchesDone ?? 0);
    const firstBatch = offset === undefined ? (opts.startBatch ?? 0) : 0;
    let itemsDone = (offset ?? 0) + batches.slice(0, firstBatch).reduce((n, batch) => n + batch.length, 0);

    let kept = 0;
    for (let b = firstBatch; b < batches.length; b++) {
      if (opts.signal?.aborted) {
        opts.debug?.observed("cancelled_between_batches");
        break; // #225: cancelled — stop before the next batch, keep prior batches
      }
      const userPrompt = spec.buildPrompt(state, batches[b], batchBase + b, batchBase + batches.length);

      const delta = await ctx
        .withRetry(
          caseId,
          spec.kind,
          () => extractBatch(ctx, caseId, state, provider, opts, spec, userPrompt, coverage, keyLines),
          ctx.opts.retries ?? 3,
          ctx.opts.backoffMs ?? 500,
        )
        .catch((err: unknown) => {
          // The batch failed after its retries, and the import with it. A cancel is an outcome, not this.
          if (!opts.signal?.aborted) opts.debug?.failedAt("ai");
          throw err;
        });

      const posture = spec.postureArtifact;
      // Renumber event ids so chunked imports don't overwrite each other (merge dedupes forensic
      // events by id, and each batch independently emits e1, e2…).
      const renumbered = {
        ...delta,
        // #4042: a posture export states configuration, so it concludes nothing on its own.
        ...(posture ? { findings: [], mitreTechniques: [] } : {}),
        forensicEvents: applySeverityFloor(delta.forensicEvents ?? [], opts.minSeverity).map((e) => ({
          ...e,
          id: `${opts.idPrefix}e${++evSeq}`,
          sources: e.sources?.length ? e.sources : [detectTool(opts.label) ?? spec.defaultSource],
          // Per EVENT, not per import: a CSV of RFC 3339 rows is recorded evidence and marking the
          // whole file would let the merge's year-clamp rewrite a real minority year — the #739
          // defect itself. Only a year the source never mentions was invented here (#739).
          ...(sourceYears.has(yearStringOf(e.timestamp)) ? {} : { yearInferred: true }),
          // Never emitted by the model, same posture as yearInferred (#933 item 21): the model has
          // no way to know a real external TLP marking, and this is the one field class where a
          // fabricated value REMOVES a safety gate (an unmarked/unrecognized event already
          // requires analyst confirmation before sharing; a fabricated GREEN/CLEAR would silently
          // clear that requirement) — exactly the prompt-injection risk this importer's own
          // untrusted log/CSV content already has to guard against elsewhere.
          sharingMarking: undefined,
          ...(posture ? { artifactName: posture } : {}),
          aiExtraction: spec.kind, // #4064
        })),
      };

      opts.debug?.omitted(
        "below_severity_floor",
        (delta.forensicEvents ?? []).length - renumbered.forensicEvents.length,
      );
      opts.debug?.counts({ kept: (kept += renumbered.forensicEvents.length) });
      state = await ctx.mergeWithAliases(state, renumbered, {
        windowSequence: -(batchBase + b + 1), // negative: distinguishes import batches from capture windows
        timestamp: opts.importedAt,
        sourceScreenshots: [opts.label], // evidence traceability: the uploaded file
      });
      await ctx.opts.stateStore.save(state);
      ctx.opts.onState?.(state);
      itemsDone += batches[b].length;
      await opts.onProgress?.(batchBase + b + 1, batchBase + batches.length, {
        format: IMPORT_ITEM_CURSOR_FORMAT,
        batchesDone: batchBase + b + 1,
        itemsDone,
        itemsTotal: spec.items.length,
        itemsHash: spec.fingerprint,
      });
    }
    return state;
  });
}

/**
 * Import an uploaded CSV (e.g. a Velociraptor result export) as evidence: extract dated forensic
 * events + IOCs from the rows, batch by batch, into the timeline — the same delta the screenshot
 * path produces. Findings/TTPs/attacker-path come afterwards from synthesize() (call it after this
 * resolves), exactly like capture.
 */
export async function analyzeCsv(
  ctx: ExtractionContext,
  caseId: string,
  csvText: string,
  opts: ImportExtractionOptions & { rowsPerBatch?: number },
): Promise<InvestigationState> {
  // Text model (same idiom as ask/explain/synthesis): CSV extraction is text reasoning, not OCR.
  const provider = ctx.opts.synthesisProvider ?? ctx.requireProvider("CSV analysis");
  const { headers, rows } = parseCsv(csvText);
  opts.debug?.counts({ total: rows.length, kept: 0 });
  if (rows.length === 0) return ctx.opts.stateStore.load(caseId);

  return runBatchedImport(ctx, caseId, provider, opts, {
    kind: "csv",
    resolveSystemPrompt: getCsvPrompt,
    defaultSource: "CSV import",
    payloadText: csvText,
    items: rows,
    ...(isSecureScoreCsv(headers) ? { postureArtifact: SECURE_SCORE_ARTIFACT } : {}),
    fingerprint: fingerprintItems([headers, ...rows], (r) => JSON.stringify(r)),
    // Batch by BOTH the row cap and a token budget: wide rows (long EDR/SIEM command-lines) could
    // otherwise pack 50 rows into a prompt that overflows the model context. Reserve room for the
    // system prompt, the state summary prepended to every batch, and the repeated header row.
    planBatches: (state, items) => {
      const overhead =
        estimateTokens(withEvidenceRule(getCsvPrompt())) +
        estimateTokens(buildStateSummary(state)) +
        estimateTokens(chunkToCsvText(headers, [])) +
        64;
      const budget = remainingBudget(overhead);
      return batchByBudget(items, opts.rowsPerBatch ?? 50, (r) => r.join(","), budget);
    },
    buildPrompt: (state, batch, index, total) =>
      `${buildStateSummary(state)}\n\nCSV ARTIFACT ROWS (batch ${index + 1}/${total}; the source file name is the ` +
      `first line of the block). Read each row's OWN time column for event times — do not use the current time:\n\n` +
      `${fenceEvidence("csv", `source: ${opts.label}\n${chunkToCsvText(headers, batch)}`)}\n\nReturn the JSON delta.`,
  });
}

// Import an uploaded generic log file (firewall logs, syslog, sshd, IIS, etc.)
// as evidence. Logs are mostly repetition, so we DEDUPLICATE deterministically
// first (aggregateLogLines collapses near-identical lines into counted patterns),
// then ask the model to triage the PATTERNS — emitting one aggregated forensic
// event only for the security-relevant ones and skipping routine noise. This
// keeps the timeline signal-rich and cuts the analysis to ~one AI call.
// Findings/TTPs/attacker-path come afterwards from synthesize().
export async function analyzeLog(
  ctx: ExtractionContext,
  caseId: string,
  logText: string,
  opts: ImportExtractionOptions & { patternsPerBatch?: number },
): Promise<InvestigationState> {
  // Text model (same idiom as ask/explain/synthesis): log triage is text reasoning, not OCR.
  const provider = ctx.opts.synthesisProvider ?? ctx.requireProvider("log analysis");
  const { lines } = parseLogLines(logText);
  opts.debug?.counts({ total: lines.length, kept: 0 });
  if (lines.length === 0) return ctx.opts.stateStore.load(caseId);

  // Collapse the raw lines into distinct, counted patterns (most frequent first). Capture the
  // aggregation stats so a cap-hit (more distinct patterns than the AI could be shown) is flagged
  // as a coverage blind spot by the import route (#10 trigger b).
  const aggStats: AggregateStats = { distinctTemplates: 0, keptTemplates: 0 };
  const maxTemplates = Number(process.env.DFIR_LOG_MAX_TEMPLATES) || undefined; // else the built-in default
  const templates = aggregateLogLines(lines, { maxTemplates }, aggStats);
  // An in-memory side channel the next import route consumes — a preview (#2515) must not leave one.
  if (!activeAiPreview())
    ctx.recordImportTruncation(
      caseId,
      aggStats.distinctTemplates > aggStats.keptTemplates ? aggStats : null,
      opts.label,
    );
  // Patterns, not rows: the model sees the kept ones; the rest are over the template cap.
  opts.debug?.fallback("log_patterns", templates.length);
  opts.debug?.omitted("over_template_cap", aggStats.distinctTemplates - aggStats.keptTemplates);

  return runBatchedImport(ctx, caseId, provider, opts, {
    kind: "log",
    resolveSystemPrompt: getLogPrompt,
    defaultSource: "Log import",
    payloadText: logText,
    items: templates,
    fingerprint: fingerprintItems(templates, (t) =>
      JSON.stringify([t.template, t.count, t.firstTimestamp, t.lastTimestamp, t.example]),
    ),
    // Batch by BOTH the pattern cap and a token budget — a few patterns with very long examples
    // shouldn't form a prompt that overflows the model context.
    planBatches: (state, items) => {
      const render = (t: (typeof templates)[number]) =>
        `×${t.count} ${t.firstTimestamp ?? ""} ${t.lastTimestamp ?? ""} ${t.example}`;
      const overhead =
        estimateTokens(withEvidenceRule(getLogPrompt())) + estimateTokens(buildStateSummary(state)) + 96;
      const budget = remainingBudget(overhead);
      return batchByBudget(items, opts.patternsPerBatch ?? 120, render, budget);
    },
    buildPrompt: (state, batch, index, total) =>
      `${buildStateSummary(state)}\n\nDEDUPLICATED LOG PATTERNS (batch ${index + 1}/${total}; ` +
      `${lines.length} raw line(s) → ${templates.length} pattern(s); the source file name is the first line ` +
      `of the block). Emit an aggregated event ONLY for security-relevant patterns; skip routine noise:\n\n` +
      `${fenceEvidence("log", `source: ${opts.label}\n${renderPatternBatch(batch)}`)}\n\nReturn the JSON delta.`,
  });
}

/** Present each pattern with its occurrence count, time span, and an example. */
function renderPatternBatch(batch: ReturnType<typeof aggregateLogLines>): string {
  return batch
    .map(
      (t, i) =>
        `[p${i + 1}] ×${t.count}` +
        (t.firstTimestamp ? ` first=${t.firstTimestamp}` : "") +
        (t.lastTimestamp && t.lastTimestamp !== t.firstTimestamp ? ` last=${t.lastTimestamp}` : "") +
        `\n     e.g. ${t.example}`,
    )
    .join("\n");
}
