// The whole-upload summary rows of a CloudTrail import, in one place for every path that builds them:
// a whole file, a streamed file's summary window and a live collection (awsImport.ts).

import type { Severity } from "./stateTypes.js";
import { awsComputeLifecycles, AWS_COMPUTE_MAX } from "./awsCompute.js";
import { awsLineages, AWS_LINEAGE_MAX } from "./awsLineage.js";
import { awsSweeps, AWS_SWEEPS_MAX } from "./awsSweeps.js";
import { aggregateEvents, type SiemEvent } from "./siemImport.js";
import { UPLOAD_SCOPE, type SummaryScope } from "./summaryScope.js";

type Row = Record<string, unknown>;

/**
 * The whole-upload summary rows, built from the raw records alone (never from the mapped rows).
 * The credential lineages (#979): built over every record of this upload, appended AFTER the
 * source-row cap under their own bound — `maxEvents` bounds source rows, a summary never evicts
 * one, and `kept` / `dropped` / `groups` count source rows alone. Then the compute lifecycles
 * (#931 item 8), keyed with this upload's identity so an identical re-import folds and two uploads
 * about one instance stay two rows. Last the sweeps (awsSweeps.ts). The order is part of the result:
 * event ids are positional.
 */
export function trailSummaries(
  fresh: Row[],
  uploadId: string,
  opts: { aggregate?: boolean; minSeverity?: Severity },
  scope: SummaryScope = UPLOAD_SCOPE,
): SiemEvent[] {
  return [
    ...aggregateEvents(awsLineages(fresh, scope), {
      aggregate: opts.aggregate,
      minSeverity: opts.minSeverity,
      maxEvents: AWS_LINEAGE_MAX + 1,
    }).events,
    ...aggregateEvents(awsComputeLifecycles(fresh, uploadId, scope), {
      aggregate: opts.aggregate,
      minSeverity: opts.minSeverity,
      maxEvents: AWS_COMPUTE_MAX + 1,
    }).events,
    ...aggregateEvents(awsSweeps(fresh, scope), {
      aggregate: opts.aggregate,
      minSeverity: opts.minSeverity,
      maxEvents: AWS_SWEEPS_MAX,
    }).events,
  ];
}
