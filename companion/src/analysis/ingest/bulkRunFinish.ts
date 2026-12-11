import type { ImportDebugRecorder } from "../importDebug.js";
import type { SuperEviction } from "../superTimelineStore.js";
import type { vrBulkInternals } from "../velociraptorImport.js";
import type { BatchTagger, BulkImportSink, BulkRunSummary } from "./velociraptorBulk.js";
import type { InvestigationState } from "../stateTypes.js";
import type { MergeCommitHooks } from "../mergeCommitCheck.js";

/**
 * The bookkeeping at the end of a batched Velociraptor run (#3576): the debug totals, the "bulk done"
 * line, the run record, and the guard for steps that run after the commit point.
 *
 * Before the commit point every one of these is inside the driver's rollback scope — a failure there
 * is a failed import and leaves the case as it was, analysis-runs list included. After it, nothing
 * can be rolled back to (the super-timeline cap has carried out the evictions the run held), so a
 * failure is reported in the log and the committed import stands.
 */

export interface BulkRunTotals {
  rows: number;
  events: number;
  forensicKept: number;
  superAppended: number;
  superEvicted: SuperEviction | undefined;
  batches: number;
  tagged: number;
  detections: number;
  dropped: number;
  belowFloor: number;
  gateDemoted: number;
}

type LogSink = Pick<BulkImportSink, "log">;

// The bulk run's decisions for the import debug record (#1736): the per-row tally the mapper kept,
// then what the floor, the forensic gate and the event cap removed. Counts only.
export function recordBulkDebug(
  debug: ImportDebugRecorder | undefined,
  vrCtx: ReturnType<typeof vrBulkInternals.newVrCtx>,
  t: BulkRunTotals,
  mode: "forensic" | "super-only",
): void {
  if (!debug) return;
  vrCtx.dbg.flush();
  debug.fallback("bulk_path");
  if (t.belowFloor) debug.omitted("below_severity_floor", t.belowFloor);
  if (t.dropped) debug.omitted("over_event_cap", t.dropped);
  if (t.gateDemoted) debug.observed("super_timeline_only", t.gateDemoted);
  const kept = mode === "forensic" ? t.forensicKept : t.superAppended;
  debug.counts({ total: t.rows, kept, dropped: t.belowFloor + t.dropped });
}

/** The run's closing log line. */
export function logBulkDone(
  sink: LogSink,
  caseId: string,
  label: string,
  totals: BulkRunTotals,
  t0: number,
): void {
  const evicted = totals.superEvicted?.count
    ? `/-${totals.superEvicted.count} at the super-timeline cap (${totals.superEvicted.setAside} set aside by a rule)`
    : "";
  const overCap = totals.dropped ? `, ${totals.dropped} graded row(s) over the event cap` : "";
  sink.log(
    `[import] ${caseId} ${label}: bulk done — ${totals.rows} row(s) → ${totals.events} event(s) in ${totals.batches} batch(es); forensic +${totals.forensicKept}, super +${totals.superAppended}${evicted}, tagger matched ${totals.tagged}${overCap} (${Math.round((performance.now() - t0) / 1000)} s)`,
    caseId,
  );
}

/** What the run record says about the run — written only once the run has committed. */
export function bulkRunSummary(
  label: string,
  mode: "forensic" | "super-only",
  totals: BulkRunTotals,
  tagger: Pick<BatchTagger, "rulesHash" | "rulePack"> | null | undefined,
  startedAt: string,
  finishedAt: string,
): BulkRunSummary {
  return {
    label,
    path: "bulk",
    mode,
    rows: totals.rows,
    events: totals.events,
    forensicKept: totals.forensicKept,
    superAppended: totals.superAppended,
    batches: totals.batches,
    tagged: totals.tagged,
    rulesHash: tagger?.rulesHash ?? null,
    ...(tagger?.rulePack !== undefined ? { rulePack: tagger.rulePack } : {}),
    startedAt,
    finishedAt,
  };
}

/**
 * Run one step that comes after the run's commit point. A failure is logged, not thrown: the rows
 * are committed, and reporting the import as failed would only lead to a retry that lands them twice.
 */
export async function afterCommit(
  sink: LogSink,
  caseId: string,
  label: string,
  step: string,
  fn: () => unknown,
): Promise<void> {
  try {
    await fn();
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    try {
      sink.log(`[import] ${caseId} ${label}: the import is committed; ${step} FAILED: ${detail}`, caseId);
    } catch {
      // The logger is what failed. The import stays committed; nothing else can report this.
    }
  }
}

/**
 * The final merge threw and the case could not be read to tell whether it saved (#3583). The run's
 * rows are kept — deleting rows whose note and IOCs may be stored is the inconsistency this guards
 * against — but nothing that assumes a commit runs: no run record and no super-timeline cap pass,
 * which could evict older rows for an import that never landed. The import reports failed.
 */
export class FinalMergeOutcomeUnknown extends Error {
  constructor(reason: string) {
    super(
      `the import's final save could not be confirmed (${reason}); its rows are kept — check the case timeline for this import's note before importing the file again`,
    );
    this.name = "FinalMergeOutcomeUnknown";
  }
}

/**
 * The forensic run's commit point (#1480): `merge` saves the import's timeline note and IOCs, and
 * "saved" is the commit (#3583). A failure after the save — the dashboards' notice, the reload behind
 * it — is logged and the import kept, as every other step after the commit is. A write that threw is
 * checked against the case (analysis/mergeCommitCheck.ts): it landed → kept; the case cannot be read
 * → FinalMergeOutcomeUnknown. Any other failure is rethrown as is, for the caller to roll back.
 */
export async function commitFinalMerge(
  sink: LogSink,
  caseId: string,
  label: string,
  merge: (hooks: MergeCommitHooks) => Promise<InvestigationState>,
): Promise<InvestigationState> {
  let saved: InvestigationState | undefined;
  let unknown = false;
  const hooks: MergeCommitHooks = {
    onSaved: (state) => {
      saved = state;
    },
    onUnknown: () => {
      unknown = true;
    },
  };
  try {
    return await merge(hooks);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    if (unknown) {
      const outcome = new FinalMergeOutcomeUnknown(reason);
      await afterCommit(sink, caseId, label, "the outcome report", () =>
        sink.log(`[import] ${caseId} ${label}: bulk FAILED: ${outcome.message}`, caseId),
      );
      throw outcome;
    }
    if (!saved) throw err;
    await afterCommit(sink, caseId, label, "the commit report", () =>
      sink.log(
        `[import] ${caseId} ${label}: the final merge saved; its notice failed: ${reason} — the import is kept`,
        caseId,
      ),
    );
    return saved;
  }
}
