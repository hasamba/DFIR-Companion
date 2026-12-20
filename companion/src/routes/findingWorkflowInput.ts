import { FINDING_WORKFLOW_STATUSES, type FindingWorkflowStatus } from "../analysis/findingWorkflow.js";
import type { RouteContext } from "./context.js";

export interface FindingWorkflowPatch {
  assignee?: string;
  status?: FindingWorkflowStatus | null;
  updatedBy?: string;
}

// Read a finding-workflow PATCH body (#87). Only fields the caller sent are applied, so a
// status-only PATCH leaves the assignee intact (and vice versa). `assignee` must be a string, or
// null to clear; `status` must be one of the vocabulary strings, or ""/null to clear (#3953: a
// non-string was String()-ed into "[object Object]" and stored). A non-string updatedBy is ignored.
export function parseFindingWorkflowPatch(
  body: unknown,
): { patch: FindingWorkflowPatch } | { problem: string } {
  const b = (body ?? {}) as Record<string, unknown>;
  const patch: FindingWorkflowPatch = {};
  if (b.assignee !== undefined) {
    if (b.assignee !== null && typeof b.assignee !== "string")
      return { problem: "assignee must be a string (or null to clear)" };
    patch.assignee = b.assignee ?? "";
  }
  if (b.status !== undefined) {
    const raw = b.status;
    if (raw === null || raw === "") patch.status = null;
    else if (typeof raw === "string" && (FINDING_WORKFLOW_STATUSES as readonly string[]).includes(raw))
      patch.status = raw as FindingWorkflowStatus;
    else
      return {
        problem: `status must be one of ${FINDING_WORKFLOW_STATUSES.join(", ")} (or empty to clear)`,
      };
  }
  if (typeof b.updatedBy === "string") patch.updatedBy = b.updatedBy;
  if (patch.assignee === undefined && patch.status === undefined)
    return { problem: "provide assignee and/or status to update" };
  return { patch };
}

// #3953: a workflow record for a finding the case does not hold is refused with a 404. Without a
// state store (a bare test app) there is nothing to check against, so the write goes ahead.
export async function findingMissing(
  stateStore: RouteContext["options"]["stateStore"],
  caseId: string,
  findingId: string,
): Promise<{ status: 404 | 500; error: string } | null> {
  if (!stateStore) return null;
  try {
    const { findings } = await stateStore.loadOverviewWithoutIocs(caseId);
    if (findings.some((f) => f.id === findingId)) return null;
    return { status: 404, error: `finding ${findingId} is not in case ${caseId}` };
  } catch (err) {
    return { status: 500, error: `could not read case state: ${(err as Error).message}` };
  }
}
