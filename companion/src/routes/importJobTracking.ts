import type { JobManager, RegisteredJob } from "../analysis/jobManager.js";
import { IMPORT_ITEM_CURSOR_START, type ImportItemCursor } from "../analysis/importItemCursor.js";
import { isAiDependent } from "./importKinds.js";

export const IMPORT_JOB_PENDING_DETAIL = "evidence committed; waiting for processing";

export function createImportJobTracking(
  manager: JobManager | undefined,
  job: RegisteredJob | undefined,
  kind: string,
  reportStatus: (done: number, total: number) => void,
) {
  return {
    start: async (): Promise<void> => {
      await job?.ready;
      if (job) {
        await manager?.checkpoint(job.jobId, {
          done: 0,
          total: 1,
          detail: `${kind} import — evidence committed; processing`,
          // #3293: marks a CSV/log job as item-cursor based before its first batch, so a crash
          // before the first checkpoint resumes at row 0, never through the batch-number path.
          ...(isAiDependent(kind) ? { cursor: IMPORT_ITEM_CURSOR_START } : {}),
        });
      }
    },
    onProgress: async (done: number, total: number, cursor?: ImportItemCursor): Promise<void> => {
      reportStatus(done, total);
      if (job) {
        await manager?.checkpoint(job.jobId, {
          done,
          total,
          detail: `${kind} import — committed batch ${done}/${total}`,
          ...(cursor ? { cursor } : {}), // #3293: where a resume continues
        });
      }
    },
    // Parse progress stays on the job only: the dashboard bar reads every "import — N/M" status as
    // commit progress, so broadcasting the read phase made the bar climb to 95% and fall back (#1438).
    onParseProgress: (done: number, total: number, detail = "reading Windows events"): void => {
      if (job) manager?.progress(job.jobId, done, total, detail);
    },
  };
}
