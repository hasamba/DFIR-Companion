import type { ForensicEvent, Severity } from "../analysis/stateTypes.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { SuperTimelineStore } from "../analysis/superTimelineStore.js";
import type { TaggerStore } from "../analysis/taggerStore.js";
import type { TagsStore } from "../analysis/tags.js";
import type { ForensicGateControlStore } from "../analysis/forensicGateControl.js";
import type { AnalysisRunStore } from "../analysis/analysisRunStore.js";
import type { ImportMemoryGuard } from "../analysis/importMemoryGuard.js";
import { resolveForensicMinSeverity } from "../analysis/forensicGate.js";
import { readTaggerSettings, runAndApplyTagger } from "../analysis/taggerRun.js";
import { hashManifestValue } from "../analysis/analysisRunHash.js";
import { withAttackerRaise } from "../analysis/attackerAddressRaise.js";
import { readAttackerAddresses, type AttackerLabelReader } from "../analysis/attackerRaiseMerge.js";
import { isAnalystWorkLog } from "../analysis/workLogFilter.js";
import { labelRowsForWrite, readLabelLedger } from "../analysis/superWriteLabel.js";
import {
  readBulkBatchRows,
  readBulkMinBytes,
  type BatchTagger,
  type BulkImportSink,
  type BulkRollbackSummary,
  type BulkRunHandle,
  type BulkRunSummary,
} from "../analysis/ingest/velociraptorBulk.js";
import { forgetRunTags, runTagIds } from "../analysis/ingest/bulkRunTagLedger.js";

/** How many times a rollback tries to remove the run's tagger tags before it reports them left (#3589). */
export const TAG_CLEANUP_ATTEMPTS = 3;
/** The wait before the first retry of that step; it doubles before each later retry (#3589). */
export const TAG_CLEANUP_RETRY_MS = 250;

/**
 * Binds the batched Velociraptor driver (analysis/ingest/velociraptorBulk.ts, #1439) to the live
 * stores. Everything here is the same collaborator the whole-file seam uses, reached through its
 * indexed method instead of a whole-state load: the forensic table's append, the super store's
 * append, the tagger's ruleset + tag writer, and the case gate as demote resolves it.
 *
 * Absent stores degrade the way they do elsewhere: no super store → the driver is not wired at all
 * (a bulk import with nowhere to put Info telemetry would drop it, and the whole-file path at least
 * keeps it in memory until demote); no tagger/tags store → the tagger step is skipped, as
 * autoTagNewEvents skips it.
 */
export interface BulkImportSinkDeps {
  stateStore: StateStore;
  superTimelineStore?: SuperTimelineStore;
  taggerStore?: TaggerStore;
  tagsStore?: TagsStore;
  forensicGateControlStore?: ForensicGateControlStore;
  analysisRunStore?: AnalysisRunStore;
  log: (msg: string, caseId?: string) => void;
  onSuperTimeline?: (caseId: string) => void;
  onTags?: (caseId: string) => void;
  /** The analyst's IOC labels: a labelled attacker address raises its rows before the gate (#4029). */
  iocAttributionStore?: AttackerLabelReader;
  env?: NodeJS.ProcessEnv;
  /** The import memory guard: a forensic run re-checks its section's admission as it grows (#2812). */
  importMemory?: Pick<ImportMemoryGuard, "openSectionCheck">;
  /** The first tag-cleanup retry wait (#3589); default TAG_CLEANUP_RETRY_MS. Tests pass 0. */
  tagCleanupRetryMs?: number;
}

const wait = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Removes the run's tagger tags by id, up to TAG_CLEANUP_ATTEMPTS times (#3589): a busy database
 * on the first try must not leave them behind. The ids stay in the run's ledger until a removal
 * succeeds. Resolves to the removed count, or to the last error, prefixed with the attempt count.
 */
async function removeRunTags(
  tagsStore: TagsStore,
  caseId: string,
  run: BulkRunHandle,
  tagIds: readonly string[],
  firstRetryMs: number,
): Promise<{ tags: number } | { tagsError: string }> {
  let lastError = "";
  for (let attempt = 1; attempt <= TAG_CLEANUP_ATTEMPTS; attempt++) {
    if (attempt > 1) await wait(firstRetryMs * 2 ** (attempt - 2));
    try {
      const tags = await tagsStore.removeTaggerTagsById(caseId, tagIds);
      forgetRunTags(run);
      return { tags };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
  }
  return { tagsError: `after ${TAG_CLEANUP_ATTEMPTS} attempt(s): ${lastError}` };
}

export function buildBulkImportSink(deps: BulkImportSinkDeps): BulkImportSink | undefined {
  const { superTimelineStore } = deps;
  if (!superTimelineStore) return undefined;
  const env = deps.env ?? process.env;

  const openTagger = async (caseId: string, mode: "forensic" | "super-only"): Promise<BatchTagger | null> => {
    const { taggerStore, tagsStore } = deps;
    if (!taggerStore || !tagsStore) return null;
    const settings = readTaggerSettings(env);
    if (!settings.auto) return null;
    let ruleset: Awaited<ReturnType<TaggerStore["load"]>>;
    let rulesHash: string;
    let rulePack: string | undefined;
    try {
      // One read (#3583): the rules that grade, their hash and their label. Throws on an invalid
      // hand-edited file → skip, as autoTagNewEvents does.
      const snap = await taggerStore.snapshot();
      ruleset = snap.ruleset;
      rulesHash = hashManifestValue(snap.text);
      rulePack = snap.label;
    } catch (err) {
      deps.log(`[tagger] ${caseId} bulk auto-tag skipped: ${(err as Error).message}`, caseId);
      return null;
    }
    if (!ruleset.rules.length) return null;
    // Severity/MITRE are raised on the batch itself (it IS the forensic candidate set), never on the
    // raw record: super-only mode and TAGGER_SCOPE=super write tags only.
    const mutateForensic = mode === "forensic" && settings.scope !== "super";
    return {
      rulesHash,
      ...(rulePack !== undefined ? { rulePack } : {}),
      async apply(id, events, onTagIds) {
        const applied = await runAndApplyTagger({
          caseId: id,
          events,
          ruleset,
          forensicTimeline: events,
          tagsStore,
          mutateForensic,
          onTagIds,
        });
        return { events: applied.forensicTimeline, matched: applied.result.totalMatched };
      },
    };
  };

  const forensicMinSeverity = async (caseId: string): Promise<Severity> => {
    const perCase = deps.forensicGateControlStore
      ? (await deps.forensicGateControlStore.load(caseId)).minSeverity
      : undefined;
    return resolveForensicMinSeverity(perCase, env.DFIR_FORENSIC_MIN_SEVERITY);
  };

  const recordRun = async (caseId: string, s: BulkRunSummary): Promise<void> => {
    if (!deps.analysisRunStore) return;
    // Which rules graded this import (#2349), when the tagger ran on it — read with its hash (#3583).
    const rulePack = s.rulesHash ? s.rulePack : undefined;
    try {
      await deps.analysisRunStore.record(caseId, {
        kind: "deterministic",
        startedAt: s.startedAt,
        finishedAt: s.finishedAt,
        versions: { schema: "import-bulk/v1", ...(s.rulesHash ? { rules: s.rulesHash } : {}) },
        input: {
          artifacts: [],
          eventIds: [],
          entityIds: [],
          selectionHash: hashManifestValue([s.label, s.rows, s.events]), // the stored file is named in parameters.label
        },
        configuration: {
          parameters: {
            analyzer: "velociraptor-import",
            label: s.label,
            path: s.path,
            mode: s.mode,
            batches: s.batches,
            rows: s.rows,
            events: s.events,
            forensicKept: s.forensicKept,
            superAppended: s.superAppended,
            taggerMatched: s.tagged,
            ...(rulePack ? { rulePack } : {}),
          },
          filteringPolicy: { scope: s.mode },
        },
        output: { entityIds: [], hashes: [], claims: [] },
      });
    } catch (err) {
      deps.log(`[import] ${caseId} bulk run record skipped: ${(err as Error).message}`, caseId);
    }
  };

  // The rollback fence (#1480): one row-id watermark covers both timelines, which share the database.
  const beginRun = (caseId: string): Promise<number> => deps.stateStore.importRowIdMark(caseId);

  // Both kinds in one transaction, by the run's own batch id; then the tags the run's tagger created
  // (#3582) — by tag id, never by the deleted rows: the tagger tags a batch before the row budget cuts
  // it and the cap can evict the run's own rows, and a row the run re-inserted may carry a tag from
  // before it. The tags step is kept apart on purpose: the rows are already gone when it runs. It is
  // retried a bounded number of times (#3589); a failure after the last try is reported, not thrown —
  // tagger tags on missing rows are inert.
  const rollback = async (caseId: string, run: BulkRunHandle): Promise<BulkRollbackSummary> => {
    const kinds =
      run.mode === "forensic"
        ? (["forensicTimeline", "superTimeline"] as const)
        : (["superTimeline"] as const);
    const undone = await deps.stateStore.rollbackImportBatch(caseId, run.fence, run.importBatchId, kinds);
    const summary: BulkRollbackSummary = {
      forensic: undone.forensicTimeline.deleted,
      super: undone.superTimeline.deleted,
      tags: 0,
    };
    const tagIds = runTagIds(run);
    if (!deps.tagsStore || !tagIds.length) return summary;
    const retryMs = deps.tagCleanupRetryMs ?? TAG_CLEANUP_RETRY_MS;
    return { ...summary, ...(await removeRunTags(deps.tagsStore, caseId, run, tagIds, retryMs)) };
  };

  const { importMemory } = deps;
  return {
    minBytes: readBulkMinBytes(env),
    batchRows: readBulkBatchRows(env),
    beginRun,
    rollback,
    // The same door guard mergeDelta applies: tool-usage narration never enters the forensic timeline.
    appendForensic: (caseId: string, events: ForensicEvent[]) =>
      deps.stateStore.appendForensicEvents(
        caseId,
        events.filter((e) => !isAnalystWorkLog(e)),
      ),
    // #2816: with the run's fence, the cap holds its evictions of earlier rows until commitSuperCap.
    appendSuper: (caseId: string, events: ForensicEvent[], holdRowId?: number) =>
      superTimelineStore.appendReporting(caseId, events, holdRowId === undefined ? {} : { holdRowId }),
    commitSuperCap: (caseId: string) => superTimelineStore.enforceCap(caseId),
    holdSuperEvictions: (caseId: string) => superTimelineStore.holdEvictions(caseId), // #3572
    superMissingOfRun: (caseId: string, run: BulkRunHandle) =>
      superTimelineStore.missingOfRun(caseId, run.fence, run.importBatchId),
    openTagger,
    openAttackerRaise: async (caseId: string) => {
      const addresses = await readAttackerAddresses(deps.iocAttributionStore, caseId, (m) =>
        deps.log(m, caseId),
      );
      return (events) => (addresses?.size ? events.map((e) => withAttackerRaise(e, addresses)) : events);
    },
    openNamedLabel: async (caseId: string) => {
      const ledger = await readLabelLedger(deps.stateStore, caseId);
      return (events) => labelRowsForWrite(events, ledger);
    },
    forensicMinSeverity,
    log: deps.log,
    onSuperTimeline: deps.onSuperTimeline,
    onTags: deps.onTags,
    recordRun,
    ...(importMemory ? { openMemoryCheck: (caseId: string) => importMemory.openSectionCheck(caseId) } : {}),
  };
}
