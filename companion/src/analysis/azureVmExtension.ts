// Azure VM extension writes (#3707). An extension write pushes an agent or a script (Custom Script
// Extension and friends) into a VM's guest — a deployment pipeline does it every release, and so does
// an attacker holding a stolen service-principal secret. What tells them apart in the Activity Log is
// WHERE the call came from: the pipeline calls from the same address every time; the attacker from
// an address that identity has never used.
//
// So a write is Medium unless the same caller already used the same IP on an EARLIER record of this
// upload — any operation, any target — and Low when it did. "Earlier record of this upload" is the
// history available at import time: a case-wide history is not kept by this importer, and a streamed
// import sees one batch at a time. Less history only ever makes a write look new (Medium), never
// familiar. A call's own lifecycle records (same correlation id) never count as its history.

type Sighting = { time: number; call: string };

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

function pairKey(caller: string, ip: string): string {
  return `${caller.trim().toLowerCase()}|${ip.trim().toLowerCase()}`;
}

/** One call's identity: its correlation id, or (without one) the operation on its target. */
function callOf(s: AzureCallSighting): string {
  return s.callId ? `id:${s.callId.toLowerCase()}` : `op:${s.op.toLowerCase()}|${s.resource.toLowerCase()}`;
}

export interface CallerHistory {
  /** True when the caller used this IP on an earlier record that belongs to a different call. */
  familiar(s: AzureCallSighting): boolean;
}

export function callerHistory(sightings: Iterable<AzureCallSighting>): CallerHistory {
  const seen = new Map<string, Sighting[]>();
  for (const s of sightings) {
    const time = Date.parse(s.time);
    if (!s.caller || !s.ip || !Number.isFinite(time)) continue;
    const key = pairKey(s.caller, s.ip);
    const list = seen.get(key) ?? [];
    list.push({ time, call: callOf(s) });
    seen.set(key, list);
  }
  return {
    familiar(s) {
      const time = Date.parse(s.time);
      if (!s.caller || !s.ip || !Number.isFinite(time)) return false;
      const call = callOf(s);
      return (seen.get(pairKey(s.caller, s.ip)) ?? []).some((h) => h.time < time && h.call !== call);
    },
  };
}

/** `<vm>/<extension>` from an extension resource id; the last two segments otherwise. */
export function extensionTarget(resource: string): string {
  const m = /\/virtualmachine(?:scaleset)?s\/([^/]+)\/extensions\/([^/]+)/i.exec(resource);
  if (m) return `${m[1]}/${m[2]}`.slice(0, 160);
  return resource.split("/").slice(-2).join("/").slice(0, 160);
}
