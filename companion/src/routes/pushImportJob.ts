import type { JobManager } from "../analysis/jobManager.js";
import type { Severity } from "../analysis/stateTypes.js";
import type { OnEvidenceStored } from "./context.js";
import { createImportJobTracking, IMPORT_JOB_PENDING_DETAIL } from "./importJobTracking.js";

/**
 * /push's evidence-first spine (#3839), the same order /import keeps: the evidence is saved, a
 * resumable "import" job row is durable, and only then is the webhook acknowledged. A restart after
 * the 202 leaves an interrupted import the analyst can resume from the stored file
 * (routes/importRecovery.ts), instead of an alert lost or a stored file nothing will process.
 *
 * The parameters are built here, not by importJobParameters(req): that reads `assetHost` from the
 * request body, which a webhook push never applied to its import.
 */
export function pushImportJobHook(o: {
  jobManager: JobManager | undefined;
  caseId: string;
  kind: string;
  minSeverity: Severity | undefined;
  /** Sends the 202. Called once the evidence and the job row are on disk. */
  acknowledge: () => void;
}): OnEvidenceStored {
  const { jobManager: manager, caseId, kind } = o;
  return async ({ storedName, importedAt, seq }) => {
    const job = manager?.register({
      caseId,
      kind: "import",
      label: `${kind}: ${storedName}`,
      detail: IMPORT_JOB_PENDING_DETAIL,
      resumable: true,
      maxRetries: 2,
      parameters: {
        kind,
        storedName,
        sequence: seq,
        importedAt,
        minSeverity: o.minSeverity ?? null,
        streaming: false,
        assetHost: null,
        kapeFolderHost: null,
      },
    });
    await job?.durable;
    o.acknowledge();
    if (!manager || !job) return;
    const tracking = createImportJobTracking(manager, job, kind, () => undefined);
    return {
      ready: () => tracking.start(), // the case's job slot, then "evidence committed; processing"
      onProgress: tracking.onProgress, // the item cursor, the way /import checkpoints it (#3859)
      finish: () => manager.finish(job.jobId),
      fail: (err) => manager.fail(job.jobId, err, { code: "import_failed", retryable: true }),
    };
  };
}
