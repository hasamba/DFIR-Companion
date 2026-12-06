// The save tail of the SIEM and host-log importers gated by the record ledger in #3361 (part B2):
// Wazuh, Security Onion, journald, auditd, Hayabusa and Chainsaw. The importer's own commit (the
// cancel check, merge, save and progress of commitDelta) runs first; the ledger is settled after it,
// so only records whose rows reached the case are marked seen (settleCloudRecords).

import type { ImportContext } from "./importContext.js";
import type { AnalysisDelta } from "../responseSchema.js";
import type { SiemEvent } from "../siemImport.js";
import type { InvestigationState } from "../stateTypes.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { commitDelta } from "./importState.js";
import { settleCloudRecords, type CloudRecordPlan } from "./cloudRecordIngest.js";

export async function commitAndSettle(
  ctx: ImportContext,
  caseId: string,
  delta: AnalysisDelta,
  plan: CloudRecordPlan,
  events: readonly SiemEvent[],
  opts: {
    label: string;
    idPrefix: string;
    importedAt: string;
    debug?: ImportDebugRecorder;
    signal?: AbortSignal;
    onProgress?: (done: number, total: number) => void;
  },
): Promise<InvestigationState> {
  const state = await commitDelta(ctx, caseId, delta, opts);
  await settleCloudRecords(ctx, caseId, plan, opts, events, opts.debug);
  return state;
}
