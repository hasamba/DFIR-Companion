// Azure VM extension writes (#3707). An extension write pushes an agent or a script (Custom Script
// Extension and friends) into a VM's guest — a deployment pipeline does it every release, and so does
// an attacker holding a stolen service-principal secret. What tells them apart in the Activity Log is
// WHERE the call came from (by network, IPv4 /24 or IPv6 /64, #3836): the pipeline calls from the same address every time; the attacker from
// an address that identity has never used.
//
// So a write is Medium unless the caller's IP is usual for it in this upload, by the baseline rule
// in azureSourceHistory.ts: used on an EARLIER, different call, and either the caller's first address
// in the upload, a day or more before, or the address of an earlier extension write. "Earlier record
// of this upload" is the history available at import time: a case-wide history is not kept (user
// decision, 2026-12-17). A call's own lifecycle records (same correlation id) never count as history.

import { addressNetwork } from "./azureCallerNetwork.js";
import { createSourceHistory, type SourceSighting } from "./azureSourceHistory.js";

/** The operation, on a VM or a scale set. Matched against the lowercased operation name. */
export const AZURE_VM_EXTENSION_WRITE_RE = /virtualmachine(?:scaleset)?s\/extensions\/write$/i;

/** The fields of one Azure record this check reads, as the importer extracted them. */
export interface AzureCallSighting {
  caller: string;
  ip: string;
  /** Normalised ISO time; "" when unreadable. */
  time: string;
  /** Correlation / operation id; "" when the export has none. */
  callId: string;
  op: string;
  resource: string;
}

const EXT_MARK = "extension-write";

/** One call's identity: its correlation id, or (without one) the operation on its target. */
function callOf(s: AzureCallSighting): string {
  return s.callId ? `id:${s.callId.toLowerCase()}` : `op:${s.op.toLowerCase()}|${s.resource.toLowerCase()}`;
}

function toSighting(s: AzureCallSighting): SourceSighting {
  return {
    identity: s.caller,
    source: addressNetwork(s.ip), // by network: a rotating pool of addresses is one source (#3836)
    time: s.time,
    call: callOf(s),
    ...(AZURE_VM_EXTENSION_WRITE_RE.test(s.op) ? { mark: EXT_MARK } : {}),
  };
}

export interface CallerHistory {
  add(s: AzureCallSighting): void;
  /** True when the caller's IP is usual for it at this record (the baseline rule above). */
  familiar(s: AzureCallSighting): boolean;
  /** True when the caller used this IP on any earlier, different call. */
  seenBefore(s: AzureCallSighting): boolean;
}

export function callerHistory(sightings: Iterable<AzureCallSighting> = []): CallerHistory {
  const history = createSourceHistory();
  const out: CallerHistory = {
    add: (s) => history.add(toSighting(s)),
    familiar: (s) => history.familiar(toSighting(s)),
    seenBefore: (s) => history.seenBefore(toSighting(s)),
  };
  for (const s of sightings) out.add(s);
  return out;
}

/** `<vm>/<extension>` from an extension resource id; the last two segments otherwise. */
export function extensionTarget(resource: string): string {
  const m = /\/virtualmachine(?:scaleset)?s\/([^/]+)\/extensions\/([^/]+)/i.exec(resource);
  if (m) return `${m[1]}/${m[2]}`.slice(0, 160);
  return resource.split("/").slice(-2).join("/").slice(0, 160);
}
