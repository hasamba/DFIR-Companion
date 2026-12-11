import type { SuperEviction } from "../superTimelineStore.js";
import type { BulkImportSink } from "./velociraptorBulk.js";
import { afterCommit } from "./bulkRunFinish.js";

type HoldSink = Pick<BulkImportSink, "commitSuperCap" | "holdSuperEvictions">;
type CommitSink = Pick<BulkImportSink, "commitSuperCap" | "log" | "onSuperTimeline">;

/**
 * #3572: run `fn` with the case's analyst-driven super-timeline evictions held — an unstar, or the
 * protection re-derive it triggers, evicts nothing while a batched import that holds its own
 * evictions (#2816) is open. Only a run that passes a fence holds (the sink has `commitSuperCap`).
 * `fn` calls `release` once its commit point has passed, BEFORE the commit cap pass, so an unstar
 * after that caps at once and no unstar lands held after the cap has run. A failed run keeps the
 * hold through its rollback; `finally` releases it on every exit, so a hold never outlives its run.
 */
export async function withBulkSuperHold<T>(
  sink: HoldSink,
  caseId: string,
  fn: (release: () => void) => Promise<T>,
): Promise<T> {
  const release = sink.commitSuperCap && sink.holdSuperEvictions ? sink.holdSuperEvictions(caseId) : () => {};
  try {
    return await fn(release);
  } finally {
    release();
  }
}

/**
 * The run's commit step for the super-timeline cap (#2816): the evictions its appends held — and
 * those an unstar during the run deferred (#3572) — are carried out now that nothing can roll the run
 * back. A failure is logged, not thrown — the rows are safely imported, and the store only sits above
 * its cap until the next append or cap pass.
 */
export async function commitBulkSuperCap(
  sink: CommitSink,
  caseId: string,
  label: string,
): Promise<SuperEviction | undefined> {
  if (!sink.commitSuperCap) return undefined;
  let evicted: SuperEviction;
  try {
    evicted = await sink.commitSuperCap(caseId);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    // Guarded: a logger that throws must not fail an import whose rows are already kept (#3576).
    await afterCommit(sink, caseId, label, "the cap pass report", () =>
      sink.log(
        `[import] ${caseId} ${label}: super-timeline cap pass FAILED: ${detail} — the super-timeline stays above its cap until the next import`,
        caseId,
      ),
    );
    return undefined;
  }
  // The pass ran: a failed refresh notice must not discard what it evicted (#3576).
  if (evicted.count)
    await afterCommit(sink, caseId, label, "the super-timeline refresh notice", () =>
      sink.onSuperTimeline?.(caseId),
    );
  return evicted;
}
