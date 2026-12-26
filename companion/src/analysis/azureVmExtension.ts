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
//
// A call that failed never makes its address usual (#4173): an attacker with a stolen account often
// fails on one operation before another succeeds. The address is usually on the call's Started record
// and the failure on a later one, so the call is judged as a whole: same call id, operation, resource
// and caller. A call with no result in the upload counts, and so does one that failed and then
// succeeded. The caller's first address is still its first over every call, failed ones included.
//
// A completion record has no caller address (#4014). It takes the grade of its own call's start: a
// record of this upload with an address and the same correlation id, operation, full resource id and
// caller, 0 to COMPLETION_WINDOW_MS earlier. The correlation id alone is not enough — one template
// deployment gives many writes one id — so two records that state different operation ids are two
// operations. No such start (no id, no full resource id, or the start is only in another upload):
// Medium.

import { addressNetwork, isFirstPartySecurityCaller } from "./azureCallerNetwork.js";
import { createSourceHistory, type SourceHistory, type SourceSighting } from "./azureSourceHistory.js";
import { keyDigest } from "./recordIdentity.js";

/** The operation, on a VM or a scale set. Matched against the lowercased operation name. */
export const AZURE_VM_EXTENSION_WRITE_RE = /virtualmachine(?:scaleset)?s\/extensions\/write$/i;

/** An extension may run for 90 minutes before Azure times it out; the rest is slack. */
export const COMPLETION_WINDOW_MS = 2 * 3_600_000;

/** More address records than this on one call: no start is picked, so the completion stays Medium. */
const MAX_STARTS_PER_CALL = 64;

/** A whole extension resource id; a VM, a resource group or "" does not say which write it was. */
const EXTENSION_ID_RE =
  /^\/subscriptions\/[^/]+\/resourcegroups\/[^/]+\/providers\/microsoft\.compute\/virtualmachine(?:scaleset)?s\/.+\/extensions\/[^/]+$/i;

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
  /** The record's own correlation id and operation id; absent or "" when it states none. */
  correlationId?: string;
  operationId?: string;
  /** The record states a failure. */
  failed?: boolean;
  /** The record states a success. */
  succeeded?: boolean;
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
  /** The start records (with an address) of this record's own call, within the window before it. */
  startsOf(s: AzureCallSighting): AzureCallSighting[];
}

/** One write call on one target by one caller; null when the record does not identify all four. */
function writeCallKey(s: AzureCallSighting): string | null {
  const id = s.correlationId?.trim();
  if (!id || !s.caller.trim() || !AZURE_VM_EXTENSION_WRITE_RE.test(s.op)) return null;
  if (!EXTENSION_ID_RE.test(s.resource.trim())) return null;
  return [id, s.op, s.resource, s.caller].map((v) => v.trim().toLowerCase()).join("\u0000");
}

const operationIdOf = (s: AzureCallSighting): string => (s.operationId ?? "").trim().toLowerCase();

/** False only when both records state an operation id and the ids differ. */
const mayBeOneOperation = (a: AzureCallSighting, b: AzureCallSighting): boolean =>
  !operationIdOf(a) || !operationIdOf(b) || operationIdOf(a) === operationIdOf(b);

function createStartIndex() {
  // Value: the call's address records by time, address, outcome and operation id; null once over the bound.
  const calls = new Map<string, Map<string, AzureCallSighting> | null>();
  return {
    add(s: AzureCallSighting): void {
      const key = s.ip ? writeCallKey(s) : null;
      if (key === null) return;
      const starts = calls.has(key) ? calls.get(key) : new Map<string, AzureCallSighting>();
      if (!starts) return;
      starts.set(`${s.time}|${s.ip}|${!!s.failed}|${operationIdOf(s)}`, s);
      calls.set(key, starts.size > MAX_STARTS_PER_CALL ? null : starts);
    },
    startsOf(s: AzureCallSighting): AzureCallSighting[] {
      const key = writeCallKey(s);
      const done = Date.parse(s.time);
      const starts = key === null ? undefined : calls.get(key);
      return [...(starts?.values() ?? [])].filter((start) => {
        const gap = done - Date.parse(start.time);
        return gap >= 0 && gap <= COMPLETION_WINDOW_MS && mayBeOneOperation(start, s);
      });
    },
  };
}

/** One call whose outcome may still be on a record not read yet. */
interface OpenCall {
  /** Its earliest dated use of each source. */
  from: readonly SourceSighting[];
  failed: boolean;
  succeeded: boolean;
}

function withSource(from: readonly SourceSighting[], s: SourceSighting): readonly SourceSighting[] {
  const time = Date.parse(s.time);
  if (!s.source || !Number.isFinite(time)) return from;
  if (from.some((x) => x.source === s.source && Date.parse(x.time) <= time)) return from;
  return [...from.filter((x) => x.source !== s.source), s];
}

/**
 * The calls that may make an address usual: all but those that failed and never succeeded (#4173).
 * A file may be newest first, so a call waits until the first question, when the whole upload is read.
 */
function createUsualCalls(): { add(s: AzureCallSighting): void; settled(): SourceHistory } {
  const history = createSourceHistory();
  const open = new Map<string, OpenCall>();
  return {
    add(s) {
      if (!s.caller.trim()) return;
      if (!s.callId) {
        if (!s.failed) history.add(toSighting(s));
        return;
      }
      // A digest, not the text: a large upload keeps one key per call.
      const key = keyDigest([s.callId, s.op, s.resource, s.caller].join("\u0000").toLowerCase());
      const call = open.get(key);
      open.set(key, {
        from: withSource(call?.from ?? [], toSighting(s)),
        failed: !!call?.failed || !!s.failed,
        succeeded: !!call?.succeeded || !!s.succeeded,
      });
    },
    settled() {
      for (const call of open.values()) {
        if (call.succeeded || !call.failed) call.from.forEach(history.add);
      }
      open.clear();
      return history;
    },
  };
}

export function callerHistory(sightings: Iterable<AzureCallSighting> = []): CallerHistory {
  const seen = createSourceHistory(); // every call, failed ones too
  const usual = createUsualCalls();
  const index = createStartIndex();
  const out: CallerHistory = {
    add: (s) => {
      seen.add(toSighting(s));
      usual.add(s);
      index.add(s);
    },
    startsOf: (s) => index.startsOf(s),
    // Both: dropping a failed first call must not make the next address the caller's first one.
    familiar: (s) => seen.familiar(toSighting(s)) && usual.settled().familiar(toSighting(s)),
    seenBefore: (s) => seen.seenBefore(toSighting(s)),
  };
  for (const s of sightings) out.add(s);
  return out;
}

/** How one extension write's source reads: its grade, its words and its aggregation key part. */
export interface ExtensionSource {
  /** Not from the caller's usual source, or not shown to be: at least Medium. */
  newSource: boolean;
  /** What the description adds; "" when nothing. */
  words: string;
  /** Keeps unlike writes apart: "usual" or "new", plus the start address a completion was matched to. */
  keyPart: string;
}

const verdict = (newSource: boolean, words: string, from = ""): ExtensionSource => ({
  newSource,
  words,
  keyPart: `${newSource ? "new" : "usual"}${from ? `|from:${from}` : ""}`,
});

function noveltyWords(ip: string, seenBefore: boolean): string {
  return seenBefore
    ? ` — ${ip} is not this caller's usual address in this upload (no earlier extension write from it succeeded)`
    : ` — first time this caller is seen from ${ip} in this upload`;
}

const byTimeThenIp = (a: AzureCallSighting, b: AzureCallSighting): number =>
  a.time.localeCompare(b.time) || a.ip.localeCompare(b.ip);

export function extensionSource(s: AzureCallSighting, history?: CallerHistory): ExtensionSource {
  // #3836: Microsoft's first-party security provider rolls an agent out from rotating addresses, so
  // its application id (never its display name) keeps the write Low.
  const firstParty = isFirstPartySecurityCaller(s.caller);
  const unusual = (x: AzureCallSighting): boolean => !firstParty && !history?.familiar(x);
  if (s.ip) {
    const isNew = unusual(s);
    return verdict(isNew, isNew ? noveltyWords(s.ip, history?.seenBefore(s) ?? false) : "");
  }
  const starts = [...(history?.startsOf(s) ?? [])].sort(byTimeThenIp);
  if (!starts.length) {
    const words = " — no caller IP to compare with this caller's usual source";
    return verdict(!firstParty, firstParty ? "" : words);
  }
  // One suspicious start is enough: its completion is never lowered.
  const failedStart = starts.find((x) => x.failed);
  const unusualStart = starts.find(unusual);
  const start = unusualStart ?? failedStart ?? starts[0];
  const why = unusualStart
    ? ", not this caller's usual address in this upload"
    : failedStart
      ? ", and that start record reports a failure"
      : "";
  return verdict(!!why, ` — call started from ${start.ip}${why}`, start.ip);
}

/** `<vm>/<extension>` from an extension resource id; the last two segments otherwise. */
export function extensionTarget(resource: string): string {
  const m = /\/virtualmachine(?:scaleset)?s\/([^/]+)\/extensions\/([^/]+)/i.exec(resource);
  if (m) return `${m[1]}/${m[2]}`.slice(0, 160);
  return resource.split("/").slice(-2).join("/").slice(0, 160);
}
