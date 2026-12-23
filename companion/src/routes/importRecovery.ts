import { withoutAttackerRaise } from "../analysis/attackerAddressRaise.js";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { autoTagNewEvents } from "../analysis/taggerAuto.js";
import { gradedIdsOf, isHeldGrade, withoutGradePending } from "../analysis/gradeMark.js";
import { clearGradePending } from "./importSettlePaged.js";
import { runUnlocked } from "./importSettleRows.js";
import { diffIocs } from "../analysis/iocsDiff.js";
import { lastCommittedImportBatch } from "../analysis/importResume.js";
import { storedImportItemCursor } from "../analysis/importItemCursor.js";
import { withRulesReadFor } from "../analysis/importRulesRead.js";
import { parseMinSeverity } from "../analysis/severityFloor.js";
import { addedForensicEvents, diffTimeline } from "../analysis/timelineDiff.js";
import type { ImportBase, RouteContext } from "./context.js";
import { cancellableByParse, isAiDependent } from "./importKinds.js";
import { parseAssetHost } from "../analysis/assetHost.js";
import { runDiskImport, streamedImportMeta } from "./importCloudStream.js";
import { isStreamKind } from "../analysis/ingest/cloudStreamProviders.js";
import { isWindowsLogStreamKind } from "./importWindowsLogStream.js";
import { recordImportRun } from "./importRunRecorder.js";
import { restatePatternIds } from "./importSettleRestatePatterns.js";
import { restateAllAiReadingCopies } from "./importSettleRestateAiReading.js";
import { catchUpCallers, catchUpHostsAndLocations } from "./importNameCatchUp.js";
import { stampResumedRows } from "./importRowRecovery.js";
import { gradeResumedRows } from "./importResumeGrade.js";
import { namedLocationLedgerChanged } from "../analysis/namedLocations.js";
import { principalLedgerChanged } from "../analysis/principalNames.js";
import { nameCallers } from "../analysis/principalNameCarry.js";
import { logImportSettled } from "./importSettle.js";
import { createSuperEvictionTally, type SuperEviction } from "../analysis/superTimelineStore.js";
import { evictedInImport } from "./importBase.js";
import { safeKind, createImportDebugRecorder } from "../analysis/importDebug.js";
import { aiExtractionFromDebug, cutAtLimitFromDebug } from "../analysis/importMeta.js";
import { cutAtLimitClause } from "../analysis/importNotification.js";
import { decodeImportedText } from "../ingest/decodeText.js";
import { trackRouteImport } from "./importNotify.js";
import { logActivity } from "../analysis/activityLog.js";
import { importHasLedgerBatches } from "../analysis/cloudRecordStore.js";

// The kinds whose streamed first run read the stored file from disk: a resume reads it the same way.
const readsStoredFile = (kind: string): boolean =>
  kind === "plaso" || kind === "velociraptor" || isStreamKind(kind) || isWindowsLogStreamKind(kind); // #2823

const importParametersSchema = z.object({
  kind: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/),
  storedName: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/),
  sequence: z.number().int().positive(),
  importedAt: z.string().datetime(),
  minSeverity: z.enum(["Critical", "High", "Medium", "Low", "Info"]).nullable(),
  streaming: z.boolean(),
  // The analyst-declared host (#1496); absent on jobs saved before it existed. Re-validated on
  // resume: the saved file is data, and a malformed value is dropped, never applied.
  assetHost: z.string().nullable().optional(),
  // An /import-file KAPE CSV's folder candidate (#3610), re-matched to the case's hosts on resume.
  kapeFolderHost: z.string().nullable().optional(),
});

export function registerImportResumeHandler(ctx: RouteContext): void {
  const { store, options } = ctx;
  options.jobManager?.registerResumeHandler(
    "import",
    async (job, signal) => {
      if (!job.caseId || !options.pipeline || !options.stateStore) {
        throw new Error("saved import can no longer reach its case pipeline");
      }
      const caseId = job.caseId;
      const parameters = importParametersSchema.parse(job.parameters);
      // A CSV/log resume is itself an LLM call: AI off = nothing sent to the model (#1806).
      if (isAiDependent(parameters.kind) && !(await ctx.getControl(caseId)).enabled)
        throw new Error("AI is off for this case — turn AI on, then resume this CSV/log import");
      const minSeverity = parseMinSeverity(parameters.minSeverity);
      const declared = parseAssetHost(parameters.assetHost ?? undefined);
      const assetHost = declared.ok ? declared.host : "";
      const folder = parseAssetHost(parameters.kapeFolderHost ?? undefined); // data, re-validated (#3610)
      const kapeFolderHost = folder.ok ? folder.host : "";
      const warn = async (action: string, error: unknown): Promise<void> => {
        const message = error instanceof Error ? error.message : String(error);
        await options.jobManager?.warn(job.id, `${action}: ${message}`);
      };
      const artifactPath = join(store.importsDir(job.caseId), parameters.storedName);
      // #2144: the case's import section, held from the baseline load through the import-meta and
      // run records. Without it a live import (/import, /push, a Velociraptor ingest) could write
      // between `before` and the diff, and its rows were credited to this resumed file. Taken after
      // the job slot (analysis/importLock.ts order). Released before the case-wide appliers and the
      // re-synthesis, as the live routes do, and in the finally on every failure and cancel path.
      const releaseLock = await ctx.importLock.acquire(caseId);
      let held = true;
      const releaseSection = (): void => {
        if (!held) return;
        held = false;
        releaseLock();
      };
      try {
        const catchUp = {
          stateStore: options.stateStore,
          runStateExclusive: ctx.runStateExclusive,
          superTimelineStore: options.superTimelineStore,
          onSuperTimeline: options.onSuperTimeline,
        };
        // #4051: what the interrupted attempt already saved is applied before the baseline, so the diff
        // does not count those rows and Undo restores them as they should read. Names only in the
        // baseline: the super-timeline append below must still take the raw ids.
        await catchUpHostsAndLocations(catchUp, caseId);
        const before = nameCallers(await options.stateStore.load(job.caseId)).state;
        // #3293: a CSV/log job saved with an item cursor resumes at the committed row/pattern; the
        // batch-number path below stays for jobs saved before it and for every other kind.
        const resumeFrom = isAiDependent(parameters.kind)
          ? storedImportItemCursor(job.lastCheckpoint?.cursor)
          : undefined;
        const startBatch = resumeFrom
          ? 0
          : Math.max(
              job.lastCheckpoint?.progress.done ?? 0,
              lastCommittedImportBatch(before.timeline, parameters.storedName),
            );
        const resumedFromStart = resumeFrom ? resumeFrom.itemsDone === 0 : startBatch === 0;
        // This attempt's own recorder (#1736): the kind is the saved one, so nothing was sniffed.
        const recorder = createImportDebugRecorder();
        recorder.detected(parameters.kind, { confident: true, decision: "resumed_job" });
        const base: ImportBase = {
          label: parameters.storedName,
          debug: recorder,
          superEvictions: createSuperEvictionTally(), // this attempt's own (#2816)
          idPrefix: String(parameters.sequence),
          importedAt: parameters.importedAt,
          ...(minSeverity ? { minSeverity } : {}),
          ...(assetHost ? { assetHost } : {}), // the same declaration the interrupted import ran with (#1496)
          ...(kapeFolderHost ? { kapeFolderHost } : {}),
          ...(signal ? { signal } : {}),
          ...(resumeFrom ? { resumeFrom } : { startBatch }),
          onProgress: async (done, total, cursor) => {
            // The same status every live import route emits, so a resumed import gets the throttled
            // `[import]` progress line through the shared onAiStatus handler (#1438).
            options.onAiStatus?.(caseId, {
              status: "analyzing",
              phase: "extracting",
              at: new Date().toISOString(),
              detail: `${parameters.kind} import — ${done}/${total}`,
            });
            await options.jobManager?.checkpoint(job.id, {
              done,
              total,
              detail: `${parameters.kind} import — committed batch ${done}/${total}`,
              ...(cursor ? { cursor } : {}), // a resume of a resume continues from here (#3293)
            });
          },
          onParseProgress: (done, total, detail = "reading Windows events") => {
            options.jobManager?.progress(job.id, done, total, detail);
          },
        };

        options.onAiStatus?.(job.caseId, {
          status: "analyzing",
          phase: "extracting",
          at: new Date().toISOString(),
          detail: resumeFrom
            ? `resuming ${parameters.kind} import after committed item ${resumeFrom.itemsDone}`
            : `resuming ${parameters.kind} import after committed batch ${startBatch}`,
        });
        // #1735: counts and kinds only — the always-on debug log keeps these at any live level.
        const debug = (step: string): void =>
          ctx.serverLogger.debug(
            `[import-debug] ${caseId}: resume kind=${safeKind(parameters.kind)} ${step}`,
            {
              caseId,
            },
          );
        debug(
          `start startBatch=${startBatch} startItem=${resumeFrom?.itemsDone ?? "-"} streaming=${parameters.streaming} ` +
            `forensicBefore=${before.forensicTimeline.length}`,
        );
        const outcome = trackRouteImport(ctx, job.caseId, parameters.storedName); // #2978
        try {
          let text: string | undefined;
          let streamMeta: ReturnType<typeof streamedImportMeta> = {};
          // Plaso, a streamed cloud export (#2303) and a streamed Velociraptor JSON Lines file (#2705)
          // re-read the stored file from disk, as the first run did.
          if (parameters.streaming && readsStoredFile(parameters.kind)) {
            await runDiskImport(ctx, parameters.kind, job.caseId, artifactPath, parameters.storedName, base);
            // #3883: consume the streamed cloud import's disclosure (its record count and caps), as
            // the live routes do; {} for the streamed kinds that stash none.
            streamMeta = streamedImportMeta(job.caseId, parameters.storedName);
          } else {
            text = decodeImportedText(await readFile(artifactPath)); // BOM-aware, as the first run read it
            const t = text; // the run record names the rules this attempt's pre-grade read (#3747)
            await withRulesReadFor(caseId, parameters.storedName, () =>
              ctx.dispatchImport(parameters.kind, caseId, t, base),
            );
          }

          // #4051: before the rows are read, so their super-timeline copies are born labelled.
          await catchUpHostsAndLocations(catchUp, caseId);
          // #4061: and stamped, before the copies and the tagger read them.
          await stampResumedRows(catchUp, caseId, parameters.storedName);
          const imported = await options.stateStore.load(job.caseId);
          // #2909: the super-timeline copy and the tagger never see the grade mark; a row marked "held"
          // (a Watson paste's) is never offered to this plain tagger.
          const artifactRows = imported.forensicTimeline.filter((event) =>
            event.sourceScreenshots.includes(parameters.storedName),
          );
          const allArtifactEvents = artifactRows.map(withoutGradePending).map(withoutAttackerRaise);
          const plainEvents = allArtifactEvents.filter((_e, i) => !isHeldGrade(artifactRows[i]));
          let graded: string[] = [];
          debug(
            `parsed artifactEvents=${allArtifactEvents.length} forensicNow=${imported.forensicTimeline.length}`,
          );
          let superTimelineAddedCount = 0;
          let superTimelineEvicted: SuperEviction | undefined;
          if (options.superTimelineStore) {
            if (allArtifactEvents.length) {
              try {
                const appended = await options.superTimelineStore.appendReporting(
                  job.caseId,
                  allArtifactEvents,
                );
                superTimelineAddedCount = appended.retained;
                superTimelineEvicted = appended.evicted;
                options.onSuperTimeline?.(job.caseId);
              } catch (error) {
                await warn("super-timeline copy failed", error);
              }
            }
          }
          if (plainEvents.length) {
            try {
              const outcome = await autoTagNewEvents(
                {
                  taggerStore: options.taggerStore,
                  tagsStore: options.tagsStore,
                  stateStore: options.stateStore,
                  analysisRunStore: options.analysisRunStore,
                  onTags: options.onTags,
                  onState: options.onState,
                  runStateExclusive: ctx.runStateExclusive,
                  logLine: (message) => ctx.serverLogger.info(message),
                },
                job.caseId,
                plainEvents,
              );
              graded = gradedIdsOf(plainEvents, outcome);
            } catch (error) {
              await warn("automatic tagging failed", error);
            }
          }
          // #4072: the live settle's own post-tagger grading, on a tagger failure too (no later
          // re-grade runs the look-alike, handle or hunt steps).
          await gradeResumedRows(catchUp, caseId, parameters.storedName, before);
          // Only rows the tagger finished on may leave among marked rows; they lose the mark after.
          const demotedState = await ctx.demoteForensicForCase(job.caseId, { graded: new Set(graded) });
          await clearGradePending(
            options.stateStore,
            ctx.runStateExclusive ?? runUnlocked,
            job.caseId,
            graded,
          );
          // #4051: after demote, as the live settle does: the demote's own super-timeline copy, the
          // fallback when the append above failed, must take the raw ids.
          await catchUpCallers(catchUp, caseId);
          const finalState = demotedState.principalNames?.length
            ? await options.stateStore.load(caseId)
            : demotedState;
          // #4043: the append skips a rebuilt row's id, the pre-crash rebuild included.
          const artifactIds = () => artifactRows.map((event) => event.id);
          if (await restatePatternIds(options.stateStore, options.superTimelineStore, caseId, artifactIds))
            options.onSuperTimeline?.(caseId);
          if (await restateAllAiReadingCopies(options.stateStore, options.superTimelineStore, caseId))
            options.onSuperTimeline?.(caseId); // #4077
          debug(
            `settled superRetained=${superTimelineAddedCount} superEvicted=${superTimelineEvicted?.count ?? 0} ` +
              `forensicAfterDemote=${finalState.forensicTimeline.length}`,
          );
          const timelineDiff = diffTimeline(before.forensicTimeline, finalState.forensicTimeline);
          const iocDiff = diffIocs(before.iocs, finalState.iocs);
          outcome.settled({
            timelineDiff,
            superTimelineAddedCount,
            superTimelineAvailable: Boolean(options.superTimelineStore), // #3042
          });
          // This handler settles inline, inside the case's import section, rather than through
          // settleForensicImport: it re-selects the pre-crash batches by stored name, because those
          // rows are already in the forensic timeline but were never settled. The done line is the
          // same one (#1438).
          logImportSettled(job.caseId, parameters.storedName, {
            forensicAdded: timelineDiff.added.length,
            forensicRemoved: timelineDiff.removed.length,
            superAdded: superTimelineAddedCount,
            superEvicted: superTimelineEvicted?.count ?? 0,
            iocsAdded: iocDiff.added.length,
            iocsRemoved: iocDiff.removed.length,
          });
          if (options.importMetaStore) {
            try {
              await options.importMetaStore.record(job.caseId, {
                kind: parameters.kind,
                file: parameters.storedName,
                diff: timelineDiff,
                superTimelineAddedCount,
                superTimelineAvailable: Boolean(options.superTimelineStore), // #3045
                superTimelineEvicted: evictedInImport(base, superTimelineEvicted),
                iocsDiff: iocDiff,
                linesIn: text ? text.split(/\r?\n/).length : 0,
                ...streamMeta,
                path: parameters.kind === "csv" || parameters.kind === "log" ? "ai" : "deterministic",
                fpPropagation: [],
                truncation: null,
                cutAtLimit: cutAtLimitFromDebug(recorder),
                // #2460: a resume past batch 0 counts only the batches it re-ran, so "kept 0" there
                // would not mean the file yielded nothing — leave the count out rather than mislead.
                ...(resumedFromStart
                  ? {
                      aiExtraction: aiExtractionFromDebug(
                        parameters.kind === "csv" || parameters.kind === "log" ? "ai" : "deterministic",
                        recorder,
                      ),
                    }
                  : {}),
              });
              options.onImportMeta?.(job.caseId);
            } catch (error) {
              await warn("import summary recording failed", error);
            }
          }
          await recordImportRun(ctx, {
            caseId: job.caseId,
            kind: parameters.kind,
            storedName: parameters.storedName,
            startedAt: parameters.importedAt,
            baseline: before,
            minSeverity,
            ...(assetHost ? { assetHost } : {}),
            path: parameters.kind === "csv" || parameters.kind === "log" ? "ai" : "deterministic",
          });
          // #3866: the activity line and the #76 undo step a live import writes, still inside the
          // section. The baseline is the state when Resume was pressed, so Undo takes back what the
          // resume added. The label's stored name also claims the streamed batches (claimBatches).
          const label = `${parameters.kind} (${parameters.storedName})`;
          void logActivity(options.activityLogStore, options.onActivity, caseId, {
            category: "import",
            action: "import",
            detail: `${label} — +${timelineDiff.added.length} event(s), +${iocDiff.added.length} IOC(s) — resumed${cutAtLimitClause(cutAtLimitFromDebug(recorder))}`,
          });
          const changed =
            timelineDiff.added.length ||
            timelineDiff.removed.length ||
            iocDiff.added.length ||
            iocDiff.removed.length ||
            // A location or name learned alone must still be undoable, as on the live routes.
            namedLocationLedgerChanged(before, finalState) ||
            principalLedgerChanged(before, finalState);
          try {
            if (changed || (await importHasLedgerBatches(options.cloudRecordStore, caseId, label))) {
              await ctx.pushImportCheckpoint(caseId, before, label, finalState);
            }
          } catch (error) {
            await warn("undo checkpoint failed", error);
          }
          releaseSection(); // the appliers and re-synthesis run outside the section, as on the live routes
          try {
            await ctx.applyWhitelistToCase(job.caseId);
          } catch (error) {
            await warn("whitelist pass failed", error);
          }
          try {
            await ctx.applyNsrlToCase(job.caseId);
          } catch (error) {
            await warn("known-good hash pass failed", error);
          }
          try {
            await ctx.applyDeobfuscationToCase(job.caseId);
          } catch (error) {
            await warn("deobfuscation pass failed", error);
          }
          ctx.resynthesizeInBackground(job.caseId);
          outcome.finished();
          options.onAiStatus?.(job.caseId, {
            status: "idle",
            at: new Date().toISOString(),
            detail:
              `resumed ${parameters.kind} import committed ` +
              `${addedForensicEvents(finalState.forensicTimeline, timelineDiff).length} new event(s)`,
          });
        } catch (error) {
          const cancelled = signal?.aborted || (error as Error).name === "AbortError";
          // A resumed import fails the way a live one does: the FAILED line and the diagnostics ring
          // entry come from recordImportFailure, once (#1438). A cancel already logged its own line
          // inside dispatchImport / importPlasoFileLogged, so it is not repeated here.
          if (!cancelled) {
            outcome.failed(error);
            ctx.recordImportFailure(job.caseId, parameters.kind, parameters.storedName, error, recorder);
          }
          options.onAiStatus?.(
            job.caseId,
            cancelled
              ? {
                  status: "idle",
                  at: new Date().toISOString(),
                  detail: "import processing cancelled; stored evidence retained",
                }
              : {
                  status: "error",
                  at: new Date().toISOString(),
                  detail: (error as Error).message,
                },
          );
          throw error;
        }
      } finally {
        releaseSection();
      }
    },
    {
      cancellable: (job) => cancellableByParse(job.parameters?.kind, job.parameters?.streaming),
    },
  );
}
