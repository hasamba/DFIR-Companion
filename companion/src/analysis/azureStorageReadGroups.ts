// Caller + container read summaries for Azure Storage data-plane logs (#3709).
//
// One blob download is an ordinary, authorised call; theft looks like reading. What separates it from
// work is the credential, the caller and the pace — a SAS or an account key carries no principal, so
// the caller address is the only "who" there is. This pass folds every successful credential read of
// an import (SAS, account key, anonymous) into one row per caller IP + account + container, with the
// download and list counts, the response bytes the service logged, the distinct blobs (a bounded
// sample by name) and the most distinct blobs read within 60 seconds. Grading:
//
//   caller on a private network (a backup job, a VNet service)          → Low
//   public caller                                                       → Medium, T1530
//   public caller + ≥ BURST_MIN_BLOBS distinct blobs within 60 s,
//                 or ≥ LARGE_READ_BYTES of responses                    → High, T1530
//
// OAuth / Kerberos reads name their principal and are left to the per-operation rows. Burst and bytes
// count downloads only — a listing returns names, not content. The row says "read", never
// "exfiltrated": the log proves the service answered, not where the bytes went.
//
// Bounded: READ_GROUPS_MAX groups (a public caller's group may evict a private one so it is never
// crowded out); BLOBS_TRACKED_MAX distinct blob names and BURST_READS_TRACKED timed downloads per
// group, the rest counted and disclosed. Records may arrive in any order — the burst is the most
// DISTINCT blobs among the downloads of any 60-second window, so re-reading blobs read hours earlier
// still counts as a burst. Pure.

import type { Severity } from "./stateTypes.js";
import type { SiemEvent } from "./siemImport.js";
import { cleanIp, normalizeTime, oneLine } from "./siemImport.js";
import { getCI, isObject, str } from "./siemFieldPick.js";
import { addressReach } from "./publicAddress.js";
import { boundedAggKey } from "./aggKey.js";
import { createStorageKeyUse } from "./azureStorageKeyUse.js";
import { createStorageNameGuess } from "./azureStorageNameGuess.js";
import {
  byteCount,
  containerObjectFromUri,
  isDownloadOp,
  isListOp,
  normalizeMechanism,
  stripPort,
} from "./azureStorageLogRecord.js";

type Row = Record<string, unknown>;

export const BURST_WINDOW_MS = 60_000;
export const BURST_MIN_BLOBS = 5;
export const LARGE_READ_BYTES = 500 * 1024 * 1024;
export const READ_GROUPS_MAX = 2_000;
export const BLOBS_TRACKED_MAX = 2_000;
export const BURST_READS_TRACKED = 20_000;
const SAMPLE_BLOBS = 10;
const CREDENTIAL_READS = new Set(["sas", "account-key", "anonymous"]);
export const READ_SUMMARY_SOURCE = "Azure Storage Logs";

interface Group {
  ip: string;
  account: string;
  container: string;
  isPublic: boolean;
  reach: string;
  downloads: number;
  lists: number;
  bytes: number;
  first: number;
  last: number;
  blobs: Set<string>; // distinct downloaded blob names
  blobsUntracked: number;
  timed: Array<{ time: number; blob: string }>; // downloads with a time, for the burst
  timedUntracked: number;
  mechanisms: Set<string>;
}

export interface StorageReadGroups {
  /** Every record, before the duplicate check: a record the case holds still shows a name exists (#4160). */
  observe(rec: Row): void;
  /** A record the case does not hold yet. */
  add(rec: Row): void;
  rows(): SiemEvent[];
}

interface Read {
  key: string;
  ip: string;
  account: string;
  container: string;
  blob: string;
  download: boolean;
  bytes: number;
  time: number;
  mechanism: string;
}

/** A successful credential read or listing, else null. `rec` is normalized (azureStorageLogRecord.ts). */
function readOf(rec: Row): Read | null {
  if (!/^storageread$/i.test(str(getCI(rec, "category")).trim())) return null;
  const status = Number(getCI(rec, "statusCode"));
  if (!(status >= 200 && status < 300)) return null;
  const op = str(getCI(rec, "operationName")).trim();
  const download = isDownloadOp(op);
  if (!download && !isListOp(op)) return null;
  const identity = getCI(rec, "identity");
  const mechanism = normalizeMechanism(str(isObject(identity) ? getCI(identity, "type") : ""));
  if (!CREDENTIAL_READS.has(mechanism)) return null;
  const props = getCI(rec, "properties");
  const account = isObject(props) ? str(getCI(props, "accountName")).trim() : "";
  const { container, object } = containerObjectFromUri(str(getCI(rec, "uri")));
  const ip = cleanIp(stripPort(str(getCI(rec, "callerIpAddress")))) || "";
  const time = Date.parse(normalizeTime(str(getCI(rec, "time"))));
  return {
    key: `${ip}|${account}|${container}`.toLowerCase(),
    ip,
    account,
    container,
    blob: oneLine(object).slice(0, 200),
    download,
    bytes: download && isObject(props) ? (byteCount(getCI(props, "responseBodySize")) ?? 0) : 0,
    time: Number.isFinite(time) ? time : NaN,
    mechanism,
  };
}

function newGroup(r: Read): Group {
  return {
    ip: r.ip,
    account: r.account,
    container: r.container,
    isPublic: !!r.ip && addressReach(r.ip) === "public",
    reach: r.ip ? addressReach(r.ip) : "unreadable",
    downloads: 0,
    lists: 0,
    bytes: 0,
    first: Infinity,
    last: -Infinity,
    blobs: new Set(),
    blobsUntracked: 0,
    timed: [],
    timedUntracked: 0,
    mechanisms: new Set(),
  };
}

function fold(g: Group, r: Read): void {
  g.mechanisms.add(r.mechanism);
  if (Number.isFinite(r.time)) {
    g.first = Math.min(g.first, r.time);
    g.last = Math.max(g.last, r.time);
  }
  if (!r.download) return void g.lists++;
  g.downloads++;
  g.bytes += r.bytes;
  if (!r.blob) return;
  if (!g.blobs.has(r.blob)) {
    if (g.blobs.size < BLOBS_TRACKED_MAX) g.blobs.add(r.blob);
    else g.blobsUntracked++;
  }
  if (!Number.isFinite(r.time)) return;
  if (g.timed.length < BURST_READS_TRACKED) g.timed.push({ time: r.time, blob: r.blob });
  else g.timedUntracked++;
}

/** The most distinct blobs downloaded within any BURST_WINDOW_MS (a sliding window over time). */
function maxBurst(g: Group): number {
  const reads = [...g.timed].sort((a, b) => a.time - b.time);
  const inWindow = new Map<string, number>();
  let best = 0;
  for (let lo = 0, hi = 0; hi < reads.length; hi++) {
    inWindow.set(reads[hi].blob, (inWindow.get(reads[hi].blob) ?? 0) + 1);
    while (reads[hi].time - reads[lo].time > BURST_WINDOW_MS) {
      const left = (inWindow.get(reads[lo].blob) ?? 1) - 1;
      if (left) inWindow.set(reads[lo].blob, left);
      else inWindow.delete(reads[lo].blob);
      lo++;
    }
    best = Math.max(best, inWindow.size);
  }
  return best;
}

const iso = (ms: number): string => (Number.isFinite(ms) ? new Date(ms).toISOString() : "");

function grade(g: Group, burst: number): { severity: Severity; why: string } {
  if (!g.isPublic)
    return {
      severity: "Low",
      why: g.reach === "private" ? "caller on a private network" : "caller address not readable",
    };
  const reasons = [
    burst >= BURST_MIN_BLOBS ? `${burst} distinct blobs within 60 s` : "",
    g.bytes >= LARGE_READ_BYTES ? `${g.bytes} response bytes` : "",
  ].filter(Boolean);
  if (reasons.length) return { severity: "High", why: `public caller, ${reasons.join(", ")}` };
  return { severity: "Medium", why: "credential read from a public caller" };
}

function summaryRow(g: Group, n: number): SiemEvent {
  const burst = maxBurst(g);
  const { severity, why } = grade(g, burst);
  const names = [...g.blobs];
  const distinct = names.length + g.blobsUntracked;
  const sample = names.slice(0, SAMPLE_BLOBS);
  const more = distinct - sample.length;
  const where = [g.account, g.container].filter(Boolean).join("/") || "(account not recorded)";
  const window = Number.isFinite(g.first) ? `, ${iso(g.first)} → ${iso(g.last)}` : "";
  const description =
    `Storage read summary: ${g.downloads} blob download(s) and ${g.lists} list call(s) by ` +
    `${[...g.mechanisms].sort().join("/")} from ${g.ip || "an unrecorded caller"} on ${where} — ` +
    `${distinct} distinct blob(s), ${g.bytes} bytes in responses, ${burst} within 60 s${window}` +
    ` [${severity}: ${why}]` +
    (g.timedUntracked ? ` (burst measured over the first ${BURST_READS_TRACKED} timed downloads)` : "") +
    (sample.length ? `; blobs: ${sample.join(", ")}${more > 0 ? ` (+${more} more)` : ""}` : "");
  return {
    id: `azure-storage-read-summary-${n}`,
    timestamp: iso(g.first) || iso(g.last) || "",
    ...(Number.isFinite(g.last) && g.last > g.first ? { endTimestamp: iso(g.last) } : {}),
    description: description.slice(0, 1200),
    severity,
    mitreTechniques: g.isPublic ? ["T1530"] : [],
    count: g.downloads + g.lists,
    sources: [READ_SUMMARY_SOURCE],
    ...(g.ip ? { srcIp: g.ip } : {}),
    aggKey: boundedAggKey(`azure-storage-read-summary|${g.ip}|${g.account}|${g.container}`.toLowerCase()),
  };
}

/** The accumulator one import feeds with every record it has not seen before. */
export function createStorageReadGroups(): StorageReadGroups {
  const groups = new Map<string, Group>();
  const keyUse = createStorageKeyUse(); // #4155: every record, for the key listing join
  const nameGuess = createStorageNameGuess(); // #4160: many container names tried by one caller
  let overflow = 0;
  const admit = (r: Read): Group | null => {
    const have = groups.get(r.key);
    if (have) return have;
    const g = newGroup(r);
    if (groups.size >= READ_GROUPS_MAX) {
      const evict = g.isPublic ? [...groups].find(([, x]) => !x.isPublic)?.[0] : undefined;
      if (evict === undefined) return null;
      const gone = groups.get(evict)!;
      overflow += gone.downloads + gone.lists;
      groups.delete(evict);
    }
    groups.set(r.key, g);
    return g;
  };
  return {
    observe: (rec) => nameGuess.observe(rec),
    add(rec) {
      keyUse.add(rec);
      nameGuess.add(rec);
      const r = readOf(rec);
      if (!r) return;
      const g = admit(r);
      if (g) fold(g, r);
      else overflow++;
    },
    rows() {
      const out = [...groups.values()].map((g, i) => summaryRow(g, i + 1));
      if (overflow)
        out.push({
          id: "azure-storage-read-summary-overflow",
          timestamp: out[0]?.timestamp ?? "",
          description: `Storage read summary: ${overflow} credential read(s) past the ${READ_GROUPS_MAX}-group cap were not summarized (private callers first)`,
          severity: "Low",
          mitreTechniques: [],
          sources: [READ_SUMMARY_SOURCE],
        });
      return [...out, ...keyUse.rows(), ...nameGuess.rows()];
    },
  };
}
