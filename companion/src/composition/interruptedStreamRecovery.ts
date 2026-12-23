/**
 * Start-up recovery of a streamed cloud import a restart cut off before its forensic merge (#3803).
 *
 * WHY. A streamed import commits its record ledger per batch and merges its forensic rows once, at the
 * end (analysis/ingest/cloudStreamImport.ts). A kill in between (the out-of-memory stop a multi-GB
 * export causes) leaves the ledger holding every record it read as "seen", and no forensic row. The
 * same file imported again (the drop folder does it on its own: the file is still in drop/) then drops
 * every record as a duplicate, so its High/Critical rows and aggregates never appear, and nobody is
 * told. Cloud collect forgets a dead attempt's batches itself (integrations/cloudCollect/
 * collectImport.ts `ledgerForget`); this is the same step for the button, job and drop-folder imports.
 *
 * WHAT IT DOES, per entry of the case's in-flight marker (routes/cloudStreamInFlight.ts):
 *   - its import's label has a timeline entry: the merge landed (commitDelta writes the entry with the
 *     rows), so the rows are in the case and the start-up re-grade handles them. The entry is cleared.
 *   - no timeline entry: its ledger batches (`<idPrefix>.<n>` under the label) are forgotten, the
 *     analyst is told (one WARN, one import activity line), and the entry is cleared.
 *   - an entry naming batches (#4071): the import returned failed and could not switch those off then.
 *     They are switched off now, whatever its label has in the timeline since.
 * The super-timeline rows the dead attempt wrote stay (analyst-only search, never the forensic record).
 *   - its ledger cannot be read or changed: the entry stays, and the pass is tried once more. When that
 *     fails too, the analyst is told to import the file again after a restart (review of #3803: a pass
 *     that cleared it let the hold release and a retry drop the cut-off rows as duplicates).
 * Runs inside the start-up import hold (composition/ungradedRecovery.ts), before any import of the case.
 * Reads the timeline and the record ledger only; never the super-timeline. Never rejects: an entry it
 * could not settle stays for the next start.
 */
import { SIGN_IN_BATCH_PREFIX } from "../analysis/caseSqliteWorkerSignIns.js";
import type { CloudRecordStore } from "../analysis/cloudRecordStore.js";
import type { ForensicRowStore } from "../analysis/forensicRows.js";
import { logActivity } from "../analysis/activityLog.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { RouteContext } from "../routes/context.js";
import { createStreamInFlight, type StreamInFlightEntry } from "../routes/cloudStreamInFlight.js";
import type { CaseStore } from "../storage/caseStore.js";

export interface InterruptedStreamDeps {
  cases: Pick<CaseStore, "stateDir" | "withCaseWrite">;
  stateStore: Pick<ForensicRowStore, "loadOverview" | "loadOverviewWithoutIocs">;
  cloudRecordStore?: Pick<CloudRecordStore, "claimBatches" | "forgetFailedAttempt">;
}

async function landedLabels(deps: InterruptedStreamDeps, caseId: string): Promise<Set<string>> {
  const store = deps.stateStore;
  const state = store.loadOverviewWithoutIocs
    ? await store.loadOverviewWithoutIocs(caseId)
    : await store.loadOverview(caseId);
  return new Set(state.timeline.flatMap((t) => t.sourceScreenshots ?? []));
}

/** What one pass settled: imports it forgot, and entries it could not check (left for the next start). */
export interface InterruptedStreamsResult {
  forgotten: StreamInFlightEntry[];
  unsettled: StreamInFlightEntry[];
}

/** One entry: forget its ledger batches when its rows never landed. True when it forgot them. */
async function settle(
  deps: InterruptedStreamDeps,
  caseId: string,
  entry: StreamInFlightEntry,
): Promise<boolean> {
  const ledger = deps.cloudRecordStore;
  const batches = ledger
    ? (await ledger.claimBatches(caseId, entry.label)).filter(
        // Its record-ledger batches, and its holds on stored sign-ins (#4063).
        (b) =>
          b.startsWith(`${entry.idPrefix}.`) || b.startsWith(`${SIGN_IN_BATCH_PREFIX}${entry.idPrefix}.`),
      )
    : [];
  if (ledger && batches.length) await ledger.forgetFailedAttempt(caseId, batches);
  return true;
}

/**
 * One case: forget the ledger of every streamed import that never merged and clear every entry it
 * settled. An entry whose ledger could not be read or changed keeps its marker entry (review of
 * #3803: clearing it let a retry drop the cut-off rows as duplicates). Rejects when the marker or the
 * timeline cannot be read.
 */
export async function forgetInterruptedStreams(
  deps: InterruptedStreamDeps,
  caseId: string,
): Promise<InterruptedStreamsResult> {
  const marker = createStreamInFlight(deps.cases);
  const entries = await marker.list(caseId);
  if (!entries.length) return { forgotten: [], unsettled: [] };
  // #4071 entries name their batches: they need no timeline, and go first.
  const held = entries.filter((e) => e.batches);
  const forgotten: StreamInFlightEntry[] = [];
  const unsettled: StreamInFlightEntry[] = [];
  const run = async (entry: StreamInFlightEntry, forget: () => Promise<boolean>): Promise<void> => {
    try {
      if (await forget()) forgotten.push(entry);
    } catch {
      unsettled.push(entry);
      return;
    }
    await marker.end(caseId, entry);
  };
  for (const entry of held)
    await run(entry, async () => {
      await deps.cloudRecordStore?.forgetFailedAttempt(caseId, entry.batches!);
      return true;
    });
  const cutOff = entries.filter((e) => !e.batches);
  const landed = cutOff.length ? await landedLabels(deps, caseId) : new Set<string>();
  for (const entry of cutOff)
    await run(entry, async () => !landed.has(entry.label) && settle(deps, caseId, entry));
  return { forgotten, unsettled };
}

const noticeOf = (e: StreamInFlightEntry): string =>
  e.batches
    ? `The records of the failed import ${e.label} are now off the case's duplicate list; ` +
      `if you have not imported the file again, do so.`
    : `Import ${e.label} was interrupted by a restart before its rows were saved; ` +
      (e.label.startsWith("evidence/cloud/")
        ? "resume the cloud collection to import it."
        : "import the file again (a file still in the drop folder is imported again on its own).");

const AFTER_RESTART =
  "import the file again after a restart of the companion (the next start checks it again), " +
  "or its records may be skipped as duplicates.";

const uncheckedOf = (e: StreamInFlightEntry): string =>
  `Import ${e.label} ${e.batches ? "failed" : "was cut off by a restart"} and could not be checked; ${AFTER_RESTART}`;

const UNCHECKED_CASE = `A streamed import a restart cut off could not be checked; if one was running, ${AFTER_RESTART}`;

type Attempt = InterruptedStreamsResult | { error: unknown };

async function attempt(deps: InterruptedStreamDeps, caseId: string): Promise<Attempt> {
  try {
    return await forgetInterruptedStreams(deps, caseId);
  } catch (error) {
    return { error };
  }
}

async function tell(ctx: RouteContext, caseId: string, detail: string): Promise<void> {
  getServerLogger().warn(`[import] ${caseId}: ${detail}`, { caseId });
  await logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
    category: "import",
    action: "import-interrupted",
    detail,
    outcome: "error",
  });
}

/**
 * The start-up pass for one case: the forget step, retried once when it could not settle an entry,
 * then one WARN and one activity line per forgotten import, and per import it still could not check.
 */
export async function forgetInterruptedStreamsOf(ctx: RouteContext, caseId: string): Promise<void> {
  const stateStore = ctx.options.stateStore;
  if (!stateStore) return;
  const deps = { cases: ctx.store, stateStore, cloudRecordStore: ctx.options.cloudRecordStore };
  const first = await attempt(deps, caseId);
  const needsRetry = "error" in first || first.unsettled.length > 0;
  const second = needsRetry ? await attempt(deps, caseId) : undefined;
  const forgotten = [
    ...("error" in first ? [] : first.forgotten),
    ...(second && !("error" in second) ? second.forgotten : []),
  ];
  for (const e of forgotten) await tell(ctx, caseId, noticeOf(e));
  const last = second ?? first;
  if ("error" in last) {
    const reason = (last.error as Error)?.message ?? String(last.error);
    const what = `could not check for streamed imports a restart interrupted: ${reason}`;
    getServerLogger().warn(`[import] ${caseId}: ${what}`, { caseId });
    await tell(ctx, caseId, UNCHECKED_CASE);
    return;
  }
  for (const e of last.unsettled) await tell(ctx, caseId, uncheckedOf(e));
}
