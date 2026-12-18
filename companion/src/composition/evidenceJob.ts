import type { StoredEvidenceJob } from "../routes/context.js";

/**
 * Run a streamed ingest's processing under the caller's job (#3839): wait for the job's slot, then
 * settle the job with the outcome. With no job (a caller that registers none) it just runs the work.
 * A failure to record the failure never masks the import's own error.
 */
export async function withEvidenceJob<T>(job: StoredEvidenceJob | void, work: () => Promise<T>): Promise<T> {
  if (!job) return work();
  let result: T;
  try {
    await job.ready();
    result = await work();
  } catch (err) {
    await job.fail(err).catch(() => undefined);
    throw err;
  }
  await job.finish();
  return result;
}
