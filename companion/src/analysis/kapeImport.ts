// Deterministic importer for KAPE / Eric Zimmerman (EZ) Tools CSV output — the host-forensics
// counterpart to the EDR/network connectors. The seventh deterministic ingest path; no AI call.
//
// EZ tools each emit a CSV with the artifact's own columns and time field(s). A KAPE collection
// is a folder of these; the analyst uploads one CSV per import. This module DETECTS which tool
// produced the CSV from its header, then maps each row to a forensic event reading the
// artifact's OWN time (program last-run, file MAC time, deletion time…) and pulling file/hash/
// process IOCs. These are EVIDENCE rows (no maliciousness verdict), so severity is Info — their
// value is the super-timeline + cross-source correlation; synthesis + the high-severity backfill
// still escalate anything that lines up with a real detection.
//
// Supported artifacts (header-detected): Prefetch (PECmd), Amcache (AmcacheParser), AppCompatCache/
// ShimCache (AppCompatCacheParser), LNK (LECmd), JumpLists (JLECmd), UsnJrnl $J + $MFT (MFTECmd),
// SRUM network usage (SrumECmd), Recycle Bin (RBCmd), Shellbags (SBECmd).

import { worstSeverity, type Severity } from "./stateTypes.js";
import { parseCsv } from "./csvImport.js";
import { parseKapeAcquisitionRows } from "./kapeAcquisitionLog.js";
import {
  aggregateEvents,
  addIoc,
  firstStr,
  baseName,
  oneLine,
  str,
  getCI,
  normalizeTime,
  type MappedEvent,
  type SiemEvent,
  type SiemIoc,
  maxEventsDefault,
} from "./siemImport.js";
import { detectTimestomp } from "./timestompDetect.js";
import { readHost, readStream, streamFlag } from "./ntfsStreams.js";
import { parseReasons, pairRenames, summarizeLifecycle, type UsnRecord } from "./usnLifecycle.js";
import { prefetchSignal } from "./prefetchExecution.js";
import {
  MAX_SRUM_ROWS,
  readSrumRow,
  totalSrum,
  srumSignal,
  srumSample,
  srumTransfer,
  type SrumRow,
} from "./srumNetwork.js";
import type { TransferInterval } from "./transferVolume.js";
import type { AggregateProvenance } from "./eventAggregate.js";
import type { LineRecordLedger } from "./lineRecordGate.js";
import { classifySrumRows, type SrumRowGate } from "./srumRecordGate.js";
import { companionLeads, type PrefetchEntry } from "./prefetchResources.js";
import { NOISY_LOLBINS } from "./winProcessBaseline.js";
import { createDecisionTally, type ImportDebugRecorder } from "./rowDecisionDebug.js";

type Row = Record<string, unknown>;

export interface KapeImportOptions {
  aggregate?: boolean;
  minSeverity?: Severity;
  maxEvents?: number;
  maxIocs?: number;
  debug?: ImportDebugRecorder; // this attempt's decision recorder (#1736)
}

export interface KapeParseResult {
  events: SiemEvent[];
  iocs: SiemIoc[];
  total: number; // data rows in the CSV
  kept: number; // events emitted (after aggregation + cap)
  dropped: number; // rows not represented (no usable time/path / capped)
  groups: number; // distinct event groups before the cap
  artifact: string; // detected EZ artifact ("Prefetch", "Amcache", …) or "unknown"
  format: string; // = artifact, for parity with the other importers
}

// ───────────────────────────── helpers ─────────────────────────────

// MFTECmd $J columns → the identity-bearing shape the lifecycle module works on. The volume comes
// from SourceFile when the export records it: entry 12345 on C: and on D: are different files, and
// one collection can contain both journals.
function toUsnRecords(rows: readonly Row[]): UsnRecord[] {
  return rows.map((row) => ({
    name: firstStr(row, ["Name"]),
    entry: firstStr(row, ["EntryNumber", "FileReferenceNumber"]),
    sequence: firstStr(row, ["SequenceNumber"]),
    parentEntry: firstStr(row, ["ParentEntryNumber", "ParentFileReferenceNumber"]),
    parentSequence: firstStr(row, ["ParentSequenceNumber"]),
    usn: firstStr(row, ["UpdateSequenceNumber", "Usn"]),
    timestamp: ezTime(getCI(row, "UpdateTimestamp")),
    reasons: parseReasons(firstStr(row, ["UpdateReasons"])),
    parentPath: firstStr(row, ["ParentPath"]),
    // SourceFile names the file the parser READ, which in a KAPE collection is the staging path
    // (E:\KAPE\Collection\C\$Extend\$J) — its drive letter is the collector's, not the host's.
    // So a real volume column is preferred, and SourceFile is used only when it is not a staging
    // path. An empty volume is honest; a wrong one silently merges two volumes' files.
    volume: usnVolume(firstStr(row, ["Volume", "VolumeName"]), firstStr(row, ["SourceFile"])),
  }));
}

// The volume a journal record belongs to, or "" when the export does not reliably say.
function usnVolume(explicit: string, sourceFile: string): string {
  const v = explicit.trim();
  if (/^[A-Za-z]:?$/.test(v)) return `${v[0].toUpperCase()}:`;
  const src = sourceFile.trim();
  // A staging path has the journal nested under a collection directory; its leading drive letter is
  // the collector's. Only a path that IS the journal at a volume root is trusted.
  if (/^[A-Za-z]:\\\$Extend\\\$(?:J|UsnJrnl)/i.test(src)) return `${src[0].toUpperCase()}:`;
  return "";
}

// EZ timestamps are UTC "yyyy-MM-dd HH:mm:ss(.fffffff)" (no zone). Truncate the 7-digit
// fraction to ms, drop the .NET min-date sentinel, then normalize (treats naive as UTC).
function ezTime(v: unknown): string {
  let t = str(v).trim();
  if (!t || t.startsWith("0001-01-01") || t.startsWith("1601-01-01")) return "";
  t = t.replace(/(\.\d{3})\d+/, "$1");
  return normalizeTime(t);
}

// How many journal rows lifecycle reconstruction will hold at once. Renames are adjacent in the
// journal, so a prefix reconstructs the same pairs a whole file would for everything inside it.
const MAX_LIFECYCLE_ROWS = 200_000;

// Prefetch reference lists run to a thousand entries each. Bounded for the same reason the journal
// pass is: the whole collection is held at once before the event cap applies.
const MAX_PREFETCH_ENTRIES = 5_000;
const MAX_REFERENCES_PER_ENTRY = 1_000;

const HASH40 = /[a-f0-9]{40}/i;
function addHash(sink: Map<string, SiemIoc>, raw: string): void {
  const m = HASH40.exec(raw.trim()); // Amcache SHA1 sometimes carries a leading "0000" prefix
  if (m) addIoc(sink, "hash", m[0].toLowerCase());
  else {
    const h = raw.trim().toLowerCase();
    if (/^[a-f0-9]{32}$|^[a-f0-9]{64}$/.test(h)) addIoc(sink, "hash", h);
  }
}
function addFile(sink: Map<string, SiemIoc>, p: string): void {
  const v = p.trim();
  if (v && v !== "-" && /[\\/]/.test(v)) addIoc(sink, "file", v.slice(0, 300));
}
function addProc(sink: Map<string, SiemIoc>, name: string): string | undefined {
  const bn = baseName(name.trim());
  if (bn && /\.\w{2,4}$/.test(bn)) {
    addIoc(sink, "process", bn);
    return bn;
  }
  return undefined;
}
function truthy(v: unknown): boolean {
  return /^(yes|true|1)$/i.test(str(v).trim());
}

/** The one FilesLoaded entry whose leaf is the executable's name, or undefined when none or several. */
export function prefetchOwnPath(filesLoaded: string, exe: string): string | undefined {
  const leaf = exe.trim().toLowerCase();
  if (!leaf) return undefined;
  const own = filesLoaded
    .split(/[,;\r\n]+/)
    .map((x) => x.trim())
    .filter((x) => x && baseName(x).toLowerCase() === leaf);
  return new Set(own.map((x) => x.toLowerCase())).size === 1 ? own[0] : undefined;
}

// ───────────────────────────── artifact profiles ─────────────────────────────

interface Profile {
  name: string;
  match: (h: Set<string>) => boolean;
  map: (row: Row, sink: Map<string, SiemIoc>) => MappedEvent | null;
}

const has = (h: Set<string>, ...keys: string[]): boolean => keys.every((k) => h.has(k.toLowerCase()));

/**
 * The account a shellbag row belongs to.
 *
 * Read from a user column when the collection added one, then from the source filename, which is
 * where SBECmd records it — `20260102120000_UsrClass_alice.csv`, `..._NTUSER_alice.csv`, or a path
 * containing `\Users\alice\`. Returns "" rather than a guess.
 */
/** Words SBECmd puts in its own filenames. None of them is an account. */
const SBECMD_OUTPUT_WORD =
  /^(?:deduplicated|output|combined|merged|all|results?|backup|export|temp|tmp|copy)$/i;

export function shellbagAccount(row: Row): string {
  const direct = firstStr(row, ["User", "UserName", "UserSID", "SID", "Account", "ProfileName"]);
  if (direct) return direct;
  const source = firstStr(row, ["SourceFile", "_Source", "HiveName", "HivePath", "File", "SourceName"]);
  if (!source) return "";
  const named = /(?:UsrClass|NTUSER(?:\.DAT)?)[_-]([^\\/_.]+)/i.exec(source);
  // SBECmd's own output words are not usernames. `..._UsrClass_Deduplicated.csv` and
  // `..._NTUSER_Output.csv` are files the tool writes, and reading them as accounts put an invented
  // name into the description, the key and every finding — worse than the "not recorded" note the
  // code already has for the case where it genuinely does not know.
  if (named && !SBECMD_OUTPUT_WORD.test(named[1])) return named[1];
  const profile = /[\\/]Users[\\/]([^\\/]+)[\\/]/i.exec(source);
  return profile ? profile[1] : "";
}

const PROFILES: Profile[] = [
  {
    name: "Prefetch",
    match: (h) => has(h, "ExecutableName", "RunCount") && (h.has("lastrun") || h.has("sourcefilename")),
    map: (row, sink) => {
      const exe = firstStr(row, ["ExecutableName"]);
      if (!exe) return null;
      const runCount = firstStr(row, ["RunCount"]);
      const proc = addProc(sink, exe);
      const time = ezTime(getCI(row, "LastRun")) || ezTime(getCI(row, "SourceModified"));
      // PECmd records up to seven PREVIOUS runs. Only the last was read, so the execution history
      // the artifact carries — how often, and over what span — never reached the timeline.
      const previous = [
        "PreviousRun0",
        "PreviousRun1",
        "PreviousRun2",
        "PreviousRun3",
        "PreviousRun4",
        "PreviousRun5",
        "PreviousRun6",
      ]
        .map((k) => ezTime(getCI(row, k)))
        .filter(Boolean);
      // Prefetch carries no command line, so the binary's NAME is all there is to grade — and ungraded it
      // stays Info, below the forensic floor, where synthesis never reads it. PECmd exports no executable
      // path column, so the location-dependent rules stay silent. See prefetchExecution.ts.
      const signal = prefetchSignal(exe);
      // The executable's own path, from the FilesLoaded list PECmd writes (`\VOLUME{…}\USERS\X\A.EXE`)
      // — when exactly one entry's leaf is the executable's name. It is what the download-mark
      // corroboration joins on (#985): a name is not identity. Two candidates name no path.
      const own = prefetchOwnPath(firstStr(row, ["FilesLoaded", "Files Loaded"]), exe);
      const host = firstStr(row, ["ComputerName", "Host"]);
      const sourceFile = firstStr(row, ["SourceFilename", "SourceFile"]);
      return {
        timestamp: time,
        description: `Prefetch: ${exe} executed${runCount ? ` (run ${runCount}×)` : ""}${
          previous.length ? `, previously ${previous.join(", ")}` : ""
        }`.slice(0, 600),
        severity: signal?.severity ?? "Info",
        mitre: signal ? signal.mitre : [],
        // Keyed on the host, the executable's own path (the name when none) and the .pf file:
        // two same-name executables in different directories are two rows, never one count.
        aggKey: `pf|${host.toLowerCase()}|${(own ?? exe).toLowerCase()}|${baseName(sourceFile).toLowerCase()}`,
        sources: ["Prefetch"],
        ...(proc ? { processName: proc } : {}),
        ...(own ? { path: own } : {}),
        ...(host ? { asset: host } : {}),
      };
    },
  },
  {
    name: "Amcache",
    match: (h) => has(h, "FullPath", "SHA1") || has(h, "FullPath", "FileKeyLastWriteTimestamp"),
    map: (row, sink) => {
      const path = firstStr(row, ["FullPath"]);
      if (!path) return null;
      const sha1 = firstStr(row, ["SHA1"]);
      if (sha1) addHash(sink, sha1);
      addFile(sink, path);
      const proc = addProc(sink, path);
      return {
        timestamp: ezTime(getCI(row, "FileKeyLastWriteTimestamp")),
        description: `Amcache: ${path}${sha1 ? ` (SHA1 ${sha1.replace(/^0+/, "").slice(0, 40)})` : ""}`.slice(
          0,
          600,
        ),
        severity: "Info",
        mitre: [],
        // The hash too: a file replaced at the same path is a second binary.
        aggKey: `amcache|${path.toLowerCase()}|${sha1.toLowerCase()}`,
        sources: ["Amcache"],
        path,
        ...(proc ? { processName: proc } : {}),
      };
    },
  },
  {
    name: "ShimCache",
    match: (h) => has(h, "Path", "LastModifiedTimeUTC") && (h.has("executed") || h.has("cacheentryposition")),
    map: (row, sink) => {
      const path = firstStr(row, ["Path"]);
      if (!path) return null;
      addFile(sink, path);
      const proc = addProc(sink, path);
      const executed = truthy(getCI(row, "Executed"));
      return {
        timestamp: ezTime(getCI(row, "LastModifiedTimeUTC")),
        // The timestamp on this event is LastModifiedTimeUTC — the FILE's modification time, not
        // when anything ran. Saying so on the row is the difference between an analyst reading the
        // timeline correctly and reading it as an execution (#909 item 1).
        description: `ShimCache: ${path} — present in the cache${
          executed ? ", execution flag set" : ""
        }; time shown is the file's modification time, not a run time`.slice(0, 600),
        severity: "Info",
        mitre: [],
        aggKey: `shim|${path.toLowerCase()}`,
        sources: ["ShimCache"],
        path,
        // ShimCache keeps its copy of the modification time in the REGISTRY, which a tool that
        // rewrites the MFT does not necessarily touch. That independence is the whole point.
        ...(ezTime(getCI(row, "LastModifiedTimeUTC"))
          ? { fileModified: ezTime(getCI(row, "LastModifiedTimeUTC")) }
          : {}),
        ...(proc ? { processName: proc } : {}),
      };
    },
  },
  {
    name: "LNK",
    match: (h) => has(h, "TargetCreated", "Arguments") && (h.has("localpath") || h.has("relativepath")),
    map: (row, sink) => {
      const target = firstStr(row, ["LocalPath", "RelativePath"]);
      const src = firstStr(row, ["SourceFile"]);
      const args = firstStr(row, ["Arguments"]);
      if (!target && !src) return null;
      if (target) addFile(sink, target);
      return {
        timestamp:
          ezTime(getCI(row, "TargetModified")) ||
          ezTime(getCI(row, "TargetCreated")) ||
          ezTime(getCI(row, "SourceModified")),
        description:
          `LNK: ${baseName(src) || "shortcut"} → ${target || "?"}${args ? ` ${oneLine(args).slice(0, 120)}` : ""}`.slice(
            0,
            600,
          ),
        severity: "Info",
        mitre: [],
        aggKey: `lnk|${(src || target).toLowerCase()}`,
        sources: ["LNK"],
        ...(target ? { path: target } : {}),
      };
    },
  },
  {
    name: "JumpLists",
    match: (h) => has(h, "AppId", "Path") && h.has("targetcreated"),
    map: (row, sink) => {
      const path = firstStr(row, ["Path"]);
      const app = firstStr(row, ["AppIdDescription", "AppId"]);
      if (!path) return null;
      addFile(sink, path);
      return {
        timestamp: ezTime(getCI(row, "TargetModified")) || ezTime(getCI(row, "TargetCreated")),
        description: `JumpList: ${app || "?"} → ${path}`.slice(0, 600),
        severity: "Info",
        mitre: [],
        aggKey: `jl|${app.toLowerCase()}|${path.toLowerCase()}`,
        sources: ["JumpLists"],
        path,
      };
    },
  },
  {
    name: "UsnJrnl",
    match: (h) => has(h, "UpdateReasons", "UpdateTimestamp"),
    map: (row, sink) => {
      const name = firstStr(row, ["Name"]);
      const reasons = firstStr(row, ["UpdateReasons"]);
      if (!name) return null;
      // The file reference — entry AND sequence — is what identifies the file across renames
      // (#909 item 7). Keeping only the name meant a rename could not be reconstructed at all.
      const entry = firstStr(row, ["EntryNumber", "FileReferenceNumber"]);
      const seq = firstStr(row, ["SequenceNumber"]);
      // A bare filename is not identity, so cross-artifact comparison refuses it. Where the export
      // recorded the directory, the event carries the full path instead — otherwise the journal
      // could never be matched against an MFT record for the same file.
      const parent = firstStr(row, ["ParentPath"]);
      const full = parent ? `${parent.replace(/[\\/]+$/, "")}\\${name}` : name;
      addFile(sink, full);
      return {
        timestamp: ezTime(getCI(row, "UpdateTimestamp")),
        description: `UsnJrnl: ${name} — ${reasons}${entry ? ` [file ${entry}-${seq || "?"}]` : ""}`.slice(
          0,
          600,
        ),
        severity: "Info",
        mitre: [],
        // Identity in the key, so two files that happened to share a name stay apart.
        aggKey: `usn|${entry}-${seq}|${name.toLowerCase()}|${reasons.toLowerCase()}`,
        sources: ["UsnJrnl"],
        path: full,
      };
    },
  },
  {
    name: "MFT",
    match: (h) => has(h, "ParentPath", "FileName") && (h.has("created0x10") || h.has("lastmodified0x10")),
    map: (row, sink) => {
      if (truthy(getCI(row, "IsDirectory"))) return null; // files only — directories are noise
      const parent = firstStr(row, ["ParentPath"]);
      const fileName = firstStr(row, ["FileName"]);
      if (!fileName) return null;
      const path = (parent ? `${parent.replace(/[\\/]+$/, "")}\\` : "") + fileName;
      // A record names a FILE, not a process — same rule as the journal mapper above (#913). The
      // path is the indicator; running every filename on the volume through addProc made documents
      // into process names that prevalence and the evidence graph then keyed on.
      addFile(sink, path);
      const size = firstStr(row, ["FileSize"]);
      // Timestomp check: MFTECmd emits $SI (Created0x10) and $FN (Created0x30) creation on the same
      // row. Pass the RAW strings (not ezTime, which drops the sub-second the truncation signal needs).
      const ts = detectTimestomp(str(getCI(row, "Created0x10")), str(getCI(row, "Created0x30")));
      // An alternate data stream is its own row (IsAds, the stream after the colon): what the
      // stream is decides its grade (ntfsStreams.ts). The host file's row reads its HasAds flag and
      // the Zone.Identifier text MFTECmd copies into ZoneIdContents (#932 item 3).
      const input = {
        path,
        isAds: streamFlag(getCI(row, "IsAds")),
        hasAds: streamFlag(getCI(row, "HasAds")),
        size,
        ...(str(getCI(row, "ZoneIdContents")) ? { contents: str(getCI(row, "ZoneIdContents")) } : {}),
      };
      const stream = readStream(input);
      const host = stream ? null : readHost(input);
      const words = stream?.words ?? host?.words ?? "";
      const grade = stream ?? host;
      const url = grade?.url ?? "";
      if (url) addIoc(sink, "url", url);
      if (grade?.referrer) addIoc(sink, "url", grade.referrer);
      const notes = [ts?.note, words].filter(Boolean).join(" — ");
      const qualifiers = grade?.qualifiers.join("; ") ?? "";
      let description = `MFT: ${path}${size && !stream ? ` (${size} bytes)` : ""}`;
      if (notes) description = `${description} — ${notes}`;
      if (qualifiers) description = `${description} — ${qualifiers}`;
      const severity = worstSeverity(ts?.severity ?? "Info", grade?.severity ?? "Info");
      return {
        timestamp: ezTime(getCI(row, "Created0x10")) || ezTime(getCI(row, "LastModified0x10")),
        description: description.slice(0, 600),
        severity,
        mitre: [...(ts?.mitre ?? []), ...(grade?.mitre ?? [])],
        aggKey: `mft|${path.toLowerCase()}`,
        sources: ["MFT"],
        path,
        ...(stream?.sha256 ? { sha256: stream.sha256 } : {}),
        ...(stream?.md5 && !stream.sha256 ? { md5: stream.md5 } : {}),
        // The MFT's own record of when the file was modified, kept structured so it can be
        // compared against ShimCache's independent copy (#909 item 8).
        ...(ezTime(getCI(row, "LastModified0x10"))
          ? { fileModified: ezTime(getCI(row, "LastModified0x10")) }
          : {}),
      };
    },
  },
  {
    name: "SRUM",
    // BytesRecvd is SrumECmd's spelling. Requiring BytesReceived meant a real export was never
    // recognised as SRUM at all (#909 item 9).
    match: (h) => h.has("bytessent") && (h.has("bytesrecvd") || h.has("bytesreceived")),
    map: (row, sink) => {
      const exe = firstStr(row, ["ExeInfo", "AppId", "Application"]);
      if (!exe) return null;
      const proc = addProc(sink, exe);
      const sent = firstStr(row, ["BytesSent"]);
      const recv = firstStr(row, ["BytesRecvd", "BytesReceived"]);
      const user = firstStr(row, ["UserName", "User"]) || firstStr(row, ["Sid", "UserId"]);
      return {
        timestamp: ezTime(getCI(row, "Timestamp")),
        // The per-row event keeps the ATTRIBUTION, not just the numbers: which user, which
        // interface. A total without them cannot be defended.
        description:
          `SRUM network: ${baseName(exe)}${user ? ` as ${user}` : ""} sent ${sent || "?"} / recv ${recv || "?"} bytes`.slice(
            0,
            600,
          ),
        severity: "Info",
        mitre: [],
        // Identity in the key: two users of one application are two facts, and one key merged them.
        aggKey: `srum|${exe.toLowerCase()}|${user.toLowerCase()}|${firstStr(row, ["InterfaceLuid", "L2ProfileId"])}`,
        sources: ["SRUM"],
        ...(proc ? { processName: proc } : {}),
      };
    },
  },
  {
    name: "RecycleBin",
    match: (h) => has(h, "DeletedOn", "FileName") && h.has("filesize"),
    map: (row, sink) => {
      const file = firstStr(row, ["FileName"]);
      if (!file) return null;
      addFile(sink, file);
      return {
        timestamp: ezTime(getCI(row, "DeletedOn")),
        description: `RecycleBin: deleted ${file}`.slice(0, 600),
        severity: "Info",
        mitre: [],
        aggKey: `rb|${file.toLowerCase()}`,
        sources: ["RecycleBin"],
        path: file,
      };
    },
  },
  {
    name: "Shellbags",
    match: (h) => has(h, "AbsolutePath") && (h.has("lastinteracted") || h.has("firstinteracted")),
    map: (row, sink) => {
      const path = firstStr(row, ["AbsolutePath"]);
      if (!path) return null;
      addFile(sink, path);
      // WHO browsed is the whole point of a shellbag (#908 item 10). A shellbag lives in a
      // per-user hive, so the account is the artifact's most important field — and it was being
      // dropped, which cost more than the label: the aggregation key was the path alone, so two
      // accounts that browsed the same folder collapsed into ONE event and one of them
      // disappeared. That is exactly the case the issue is about.
      //
      // SBECmd writes no user column, so the identity has to come from whatever the collection
      // preserved: an added column, the source filename (SBECmd names its output for the hive it
      // read), or a Velociraptor `_Source`. When none of those survived, the event says the
      // attribution was not recorded rather than implying the browsing was unattributed.
      const account = shellbagAccount(row);
      return {
        timestamp: ezTime(getCI(row, "LastInteracted")) || ezTime(getCI(row, "FirstInteracted")),
        description:
          `Shellbag: ${path}` +
          (account
            ? ` [user: ${account}]`
            : " [user: not recorded by this collection — a shellbag is per-user, so the account is unknown here, not absent]"),
        severity: "Info",
        mitre: [],
        aggKey: `sb|${account.toLowerCase()}|${path.toLowerCase()}`,
        sources: ["Shellbags"],
        path,
      };
    },
  },
];

// Each profile's time columns, in the order its mapper tries them (#1736). The import debug record
// names the one that dated a row — the first here whose value reads as the event's own time.
const PROFILE_TIME_KEYS: Readonly<Record<string, readonly string[]>> = {
  Prefetch: ["LastRun", "SourceModified"],
  Amcache: ["FileKeyLastWriteTimestamp"],
  ShimCache: ["LastModifiedTimeUTC"],
  LNK: ["TargetModified", "TargetCreated", "SourceModified"],
  JumpLists: ["TargetModified", "TargetCreated"],
  UsnJrnl: ["UpdateTimestamp"],
  MFT: ["Created0x10", "LastModified0x10"],
  SRUM: ["Timestamp"],
  RecycleBin: ["DeletedOn"],
  Shellbags: ["LastInteracted", "FirstInteracted"],
};

function profileTimeKey(profile: string, row: Row, timestamp: string): string {
  for (const k of PROFILE_TIME_KEYS[profile] ?? []) if (ezTime(getCI(row, k)) === timestamp) return k;
  return "";
}

function detectProfile(headers: string[]): Profile | null {
  const set = new Set(headers.map((h) => h.trim().toLowerCase()));
  for (const p of PROFILES) if (p.match(set)) return p;
  return null;
}

// ───────────────────────────── top-level parse ─────────────────────────────

export function parseKapeCsv(text: string, opts: KapeImportOptions = {}): KapeParseResult {
  return parseKapeTable(parseCsv(text), opts);
}

const rowOf = (headers: readonly string[], cols: readonly string[]): Row =>
  Object.fromEntries(headers.map((h, i) => [h.trim(), cols[i] ?? ""]));

// The import path (#3361): a SRUM CSV's rows are classified against the case's record ledger first
// (srumRecordGate.ts). Any other profile, or no ledger, is parseKapeCsv unchanged.
export async function parseKapeCsvGated(
  text: string,
  opts: KapeImportOptions & { recordLedger?: LineRecordLedger } = {},
): Promise<KapeParseResult> {
  const table = parseCsv(text);
  const { headers, rows } = table;
  const ledger = opts.recordLedger;
  if (!ledger || !headers.length || detectProfile(headers)?.name !== "SRUM")
    return parseKapeTable(table, opts);
  const gate = await classifySrumRows(
    ledger,
    rows.length,
    (i) => {
      const row = rowOf(headers, rows[i]);
      return firstStr(row, ["ExeInfo", "AppId", "Application"]) ? row : null;
    },
    (row) => ezTime(getCI(row, "Timestamp")),
  );
  return parseKapeTable(table, opts, { gate, provenance: ledger.provenance });
}

function parseKapeTable(
  { headers, rows }: { headers: string[]; rows: string[][] },
  opts: KapeImportOptions,
  srum?: { gate: SrumRowGate; provenance: AggregateProvenance },
): KapeParseResult {
  const maxIocs = opts.maxIocs ?? 5000;
  // The acquisition log shape (_copylog.csv / _skiplog.csv, #932 item 1) is checked FIRST — it
  // describes ACQUISITION of a file, not artifact content, so it never enters the PROFILES
  // dispatch below. Parsed in its own sibling module (kapeAcquisitionLog.ts), never added here.
  // Reuses THIS function's own single `parseCsv` call — a large existing MFT/UsnJrnl export can
  // run to millions of rows, and parsing it a second time just to learn it is not an acquisition
  // log was a real perf regression (Codex code review finding #5).
  const acquisition = parseKapeAcquisitionRows(headers, rows, {
    aggregate: opts.aggregate,
    maxEvents: opts.maxEvents,
  });
  if (acquisition) {
    opts.debug?.fallback("kape_acquisition_log");
    return acquisition;
  }
  const profile = headers.length ? detectProfile(headers) : null;
  if (!profile) {
    opts.debug?.skipped("unrecognized_ez_tool", rows.length);
    return {
      events: [],
      iocs: [],
      total: rows.length,
      kept: 0,
      dropped: rows.length,
      groups: 0,
      artifact: "unknown",
      format: "unknown",
    };
  }

  const iocSink = new Map<string, SiemIoc>();
  const mapped: MappedEvent[] = [];
  const usnRows: Row[] = [];
  const srumRows: SrumRow[] = [];
  const srumSamples = new Map<string, TransferInterval[]>(); // per-row event aggKey → its byte samples (#3235)
  const prefetchEntries: PrefetchEntry[] = [];
  const tally = opts.debug ? createDecisionTally() : undefined;
  for (const [index, cols] of rows.entries()) {
    const row = rowOf(headers, cols);
    // A SRUM row the case already holds (#3361) maps into a throwaway sink and is not kept; it still
    // counts toward the file's SRUM totals below, which describe the whole export.
    const duplicate = srum?.gate.isDuplicate(index) ?? false;
    const read = profile.map(row, duplicate ? new Map() : iocSink);
    const m = read && !duplicate ? (srum ? srum.gate.stamp(index, read) : read) : null;
    if (m) mapped.push(m);
    if (tally) {
      const timeKey = read?.timestamp ? profileTimeKey(profile.name, row, read.timestamp) : "";
      const dir = profile.name === "MFT" && truthy(getCI(row, "IsDirectory"));
      if (!read) tally.skipped.add(dir ? "directory_entry" : "missing_required_field");
      else if (timeKey) tally.fields.add("timestamp", timeKey);
      else tally.observed.add(read.timestamp ? "timestamp_from_other_column" : "empty_timestamp");
    }
    // Bounded. A real $J export runs to millions of rows, and lifecycle reconstruction holds every
    // one it is given, sorts a copy, and allocates a record per row — all BEFORE maxEvents applies.
    // Unbounded, that exhausts the process before any capped result is produced.
    if (profile.name === "UsnJrnl" && usnRows.length < MAX_LIFECYCLE_ROWS) usnRows.push(row);
    if (profile.name === "Prefetch") {
      // PECmd lists every file the executable referenced while starting, in FilesLoaded, and the
      // volumes in Directories. That list is the half of the artifact that answers "what else came
      // with it" (#909 item 10) — the importer was keeping only the name and a run count.
      const exe = firstStr(row, ["ExecutableName"]);
      if (exe && prefetchEntries.length < MAX_PREFETCH_ENTRIES) {
        const loaded = firstStr(row, ["FilesLoaded", "Files Loaded"]);
        prefetchEntries.push({
          executable: exe,
          host: firstStr(row, ["ComputerName", "Host"]),
          volumeSerial: firstStr(row, ["Volume0Serial", "VolumeSerial"]),
          runCount: Number(firstStr(row, ["RunCount"])) || 0,
          lastRun: ezTime(getCI(row, "LastRun")),
          // PECmd separates the list with commas; some exports use semicolons or newlines.
          referenced: loaded
            .split(/[,;\r\n]+/)
            .map((x) => x.trim())
            .filter(Boolean)
            .slice(0, MAX_REFERENCES_PER_ENTRY),
        });
      }
    }
    if (profile.name === "SRUM") {
      const r = readSrumRow((k) => getCI(row, k));
      if (r) srumRows.push({ ...r, timestamp: ezTime(r.timestamp) || r.timestamp });
      if (r && m && srumRows.length < MAX_SRUM_ROWS) {
        const list = srumSamples.get(m.aggKey) ?? [];
        list.push(srumSample({ ...r, timestamp: ezTime(r.timestamp) || r.timestamp }));
        srumSamples.set(m.aggKey, list);
      }
    }
  }

  // Lifecycle reconstruction needs every record at once: a rename is TWO records, and which names a
  // file was known under is a property of the whole journal, not of any single row (#909 item 7).
  // Totals per application AND user AND interface, over deduplicated rows (#909 item 9). One row
  // per hour says nothing; the total is the evidence, and it is only defensible with the
  // attribution and the interval attached.
  for (const t of totalSrum(srumRows)) {
    const signal = srumSignal(t);
    if (!signal) continue;
    mapped.push({
      timestamp: t.last || t.first,
      description: `SRUM total: ${signal.note}`.slice(0, 900),
      severity: signal.severity,
      mitre: signal.mitre,
      aggKey: `srum|total|${t.app.toLowerCase()}|${(t.sid || t.user).toLowerCase()}|${t.interfaceId}`,
      sources: ["SRUM"],
      ...(t.app ? { processName: baseName(t.app) } : {}),
    });
  }

  // What else on this host referenced the same unusual files as an executable already worth
  // grading. The suspects are not decided here — prefetchExecution.ts already says which names earn
  // more than Info, and this answers "what came with it" for those (#909 item 10).
  // Graded, but NOT the ones the repository's own baseline already calls constant stock-host noise.
  // rundll32.exe is in the dual-use list and in NOISY_LOLBINS, so seeding on it made every managed
  // endpoint produce companion leads.
  const suspects = [
    ...new Set(
      prefetchEntries
        .filter((e) => prefetchSignal(e.executable) !== null)
        .map((e) => e.executable.toLowerCase())
        .filter((n) => !NOISY_LOLBINS.has(n)),
    ),
  ];
  for (const suspect of suspects) {
    for (const lead of companionLeads(prefetchEntries, suspect)) {
      // Only the leads that point somewhere a shipped program does not keep resources. The rest are
      // the ordinary-coincidence tail, and the dedicated KAPE import route does not demote Info
      // rows, so emitting them would put that tail straight into the forensic timeline.
      if (!lead.inUserWritable) continue;
      // Dated from the companion's own last run. An empty timestamp sorts after every real event,
      // which puts a lead about two executions nowhere near either of them.
      const when = prefetchEntries.find((e) => e.executable.toLowerCase() === lead.companion)?.lastRun ?? "";
      mapped.push({
        timestamp: when,
        description: `Prefetch companions: ${lead.note}`.slice(0, 900),
        // A shared reference LINKS two executions; it does not explain either, so it is a lead.
        severity: "Low",
        mitre: [],
        aggKey: `pf|companion|${lead.suspect}|${lead.companion}`,
        sources: ["Prefetch"],
        processName: lead.companion,
      });
    }
  }

  const usnRecords = toUsnRecords(usnRows);
  // Files the journal shows being DELETED, and files it knew under several names. This is where the
  // deleted-Prefetch case surfaces: a .pf record carrying FILE_DELETE is an execution artifact
  // removed, which is anti-forensics rather than housekeeping.
  for (const life of summarizeLifecycle(usnRecords)) {
    const prefetchDeleted = life.deletedSeen && life.names.some((n) => /\.pf$/i.test(n));
    const multiName = life.names.length > 1;
    if (!prefetchDeleted && !multiName) continue;
    mapped.push({
      timestamp: life.last || life.first,
      description:
        `UsnJrnl lifecycle: ${life.note}` +
        (prefetchDeleted
          ? " A Prefetch file being deleted removes execution evidence; Windows does not routinely delete them individually."
          : ""),
      severity: prefetchDeleted ? "Medium" : "Info",
      mitre: prefetchDeleted ? ["T1070.004"] : [],
      aggKey: `usn|life|${life.reference}`,
      sources: ["UsnJrnl"],
      path: life.names[life.names.length - 1],
    });
  }

  for (const pair of pairRenames(usnRecords)) {
    mapped.push({
      timestamp: pair.timestamp,
      description: `UsnJrnl: ${pair.newName} — ${pair.note}`.slice(0, 600),
      severity: pair.severity,
      mitre: [],
      aggKey: `usn|${pair.kind}|${pair.reference}|${pair.oldName.toLowerCase()}|${pair.newName.toLowerCase()}|${pair.oldParent}|${pair.newParent}`,
      sources: ["UsnJrnl"],
      path: pair.newName,
    });
  }

  if (usnRows.length === MAX_LIFECYCLE_ROWS && rows.length > MAX_LIFECYCLE_ROWS)
    tally?.observed.add("lifecycle_rows_capped");
  tally?.flush(opts.debug);

  const aggregated = aggregateEvents(mapped, {
    aggregate: opts.aggregate,
    minSeverity: opts.minSeverity,
    maxEvents: opts.maxEvents ?? maxEventsDefault(),
    ...(srum ? { provenance: srum.provenance } : {}),
  });
  const { groups } = aggregated;
  // Each per-row SRUM event carries every byte sample of its group — the rollup reads intervals.
  const events = srumSamples.size
    ? aggregated.events.map((e) => {
        const transfer = srumTransfer(srumSamples.get(e.aggKey ?? "") ?? []);
        return transfer ? { ...e, transfer } : e;
      })
    : aggregated.events;

  const represented = events.reduce((n, e) => n + (e.count ?? 1), 0);
  return {
    events,
    iocs: [...iocSink.values()].slice(0, maxIocs),
    total: rows.length,
    kept: events.length,
    dropped: Math.max(0, rows.length - (srum?.gate.duplicates ?? 0) - represented),
    groups,
    artifact: profile.name,
    format: profile.name,
  };
}
