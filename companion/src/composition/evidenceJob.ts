import type { ImportItemCursor } from "../analysis/importItemCursor.js";
import type { StoredEvidenceJob } from "../routes/context.js";
import type { AiStatusEvent } from "./appOptions.js";

/**
 * Run a streamed ingest's processing under the caller's job (#3839): wait for the job's slot, then
 * settle the job with the outcome. With no job (a caller that registers none) it just runs the work.
 * A failure to record the failure never masks the import's own error.
 */
export async function withEvidenceJob<T>(
  job: StoredEvidenceJob | void,
  work: (job: StoredEvidenceJob | void) => Promise<T>,
): Promise<T> {
  if (!job) return work(job);
  let result: T;
  try {
    await job.ready();
    result = await work(job);
  } catch (err) {
    await job.fail(err).catch(() => undefined);
    throw err;
  }
  await job.finish();
  return result;
}

/**
 * A streamed ingest's progress callback: the "N/M" extracting status, then the job's own checkpoint
 * of the committed batch's item cursor (#3859). Without the checkpoint a resumed push restarted at
 * row 0 and re-sent every batch already in the timeline, as fresh events beside the first copies.
 */
export function extractionProgress(
  job: StoredEvidenceJob | void,
  kind: string,
  broadcast: (event: AiStatusEvent) => void,
): (done: number, total: number, cursor?: ImportItemCursor) => Promise<void> {
  return async (done, total, cursor) => {
    broadcast({
      status: "analyzing",
      phase: "extracting",
      at: new Date().toISOString(),
      detail: `${kind} import — ${done}/${total}`,
    });
    await job?.onProgress?.(done, total, cursor);
  };
}
