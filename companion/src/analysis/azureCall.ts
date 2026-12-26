// Which Azure Run Command call an Activity Log record belongs to, and which stage of it (#4136).
// A role assignment write (#4167) is read the same way: a begin and an end record of one grant.
//
// The Activity Log writes one call as Started, Accepted, then Succeeded or Failed. They share the
// correlation id, but not the operation id. A deployment gives ONE correlation id to everything it
// does, so the operation, the resource and the caller are part of the key. Constants and types only
// besides the reader: azureCallFold.ts joins the rows. Pure.

import { AZURE_RUN_COMMAND_RE } from "./azureComputeState.js";
import { boundedAggKey } from "./aggKey.js";

export type AzureCallStage = "Started" | "Accepted" | "Running" | "Succeeded" | "Failed" | "Canceled";

export interface AzureCall {
  key: string;
  stage: AzureCallStage;
  /** The name of a managed Run Command (`<vm>/runCommands/<name>`), or "". */
  name: string;
  /** Only on a role assignment write (#4167). */
  grant?: AzureGrant;
}

/** What one record of a role assignment write says about the grant. */
export interface AzureGrant {
  /** The role, the account and the scope, or "": as a rule only the begin record holds them. */
  role: string;
  /** Why Azure refused it, in the record's own words, or "". */
  reason: string;
}

/** What a mapped row carries for the fold; never stored on an event. */
export interface AzureCallRow {
  azureCall?: AzureCall;
  /** The name and machine of a Defender for Cloud alert: a counted row holds one of them only (#4154). */
  alertSubject?: string;
}

// The REST / az words, and the Log Analytics ones ("Start", "Accept", "Success", "Failure").
const STAGES: readonly [RegExp, AzureCallStage][] = [
  [/^start(ed)?$/i, "Started"],
  [/^accept(ed)?$/i, "Accepted"],
  [/^running$/i, "Running"],
  [/^(succeeded|success)$/i, "Succeeded"],
  [/^fail(ed|ure)?$/i, "Failed"],
  [/^cancell?ed$/i, "Canceled"],
];
const NAME_MAX = 80;

/** The call of one record, or undefined: another operation, or it does not say which call it is. */
export function azureCallOf(r: {
  operation: string;
  resource: string;
  caller: string;
  correlationId: string;
  status: string;
  /** Only for a role assignment write: the assignment id of the record's resource, and its facts. */
  grant?: AzureGrant & { assignmentId: string };
}): AzureCall | undefined {
  if (!r.correlationId) return undefined;
  // Without an assignment id, two grants of one deployment look the same, so nothing is joined. The
  // resource can be empty: Log Analytics names no resource group for a subscription-wide grant.
  const named = r.grant ? r.grant.assignmentId : AZURE_RUN_COMMAND_RE.test(r.operation) && r.resource;
  if (!named) return undefined;
  const stage = STAGES.find(([re]) => re.test(r.status.trim()))?.[1];
  if (!stage) return undefined;
  const name = /\/runcommands\/([^/]+)\/?$/i.exec(r.resource)?.[1] ?? "";
  const assignment = r.grant ? `|${r.grant.assignmentId}` : "";
  return {
    key: boundedAggKey(
      `azure-call|${r.operation}|${r.resource}|${r.caller}|${r.correlationId}${assignment}`.toLowerCase(),
    ),
    stage,
    name: name.replace(/[^\w.-]/g, "_").slice(0, NAME_MAX),
    ...(r.grant ? { grant: { role: r.grant.role, reason: r.grant.reason } } : {}),
  };
}
