// Mapping for a THOR (Nextron) finding that arrives THROUGH Velociraptor rather than as a THOR file.
//
// `Generic.Scanner.ThorZIP/ThorResultsJson` streams THOR's JSON-Lines log back one row per line, so the
// findings reach the Velociraptor importer as ordinary rows. Left to the generic mapper they came out
// as "Velociraptor [Generic.Scanner.ThorZIP/ThorResultsJson]: Possibly Dangerous file found" — the
// artifact plumbing named, the FINDING not. Which file? Which log entry? Which rule fired? All of it
// sat in the row, unread: the generic mapper looks for `OSPath`/`Exe`/`Image`, and THOR writes `file`,
// `entry`, `process_name`, `parent`, `reason_N`, `rulename_N`.
//
// So the same scan disagreed with itself depending on how it was collected — analysis/thorImport.ts
// reads all of those when the analyst drops the JSON on the import button. This module is the shared
// answer: THOR rows are described, graded and keyed the THOR way on both paths.
//
// Its own module because analysis/velociraptorImport.ts is frozen by the file-size ledger (#384).
import { boundedAggKey } from "./aggKey.js";
import { createHash } from "node:crypto";
import { getCI, isObject, str } from "./siemImport.js";
import type { Severity } from "./stateTypes.js";
import { isCollectorClientExePath, isCollectorToolTreePath } from "./detectionStackPaths.js";

type Row = Record<string, unknown>;

// THOR level → severity, identical to thorImport.ts LEVEL_SEVERITY. `error` is the scanner failing
// ("THOR already running", an unreadable file), not a detection (#2884).
const LEVEL: Record<string, Severity> = {
  alert: "Critical",
  warning: "High",
  notice: "Medium",
  info: "Info",
  error: "Info",
};

// What the finding is ABOUT, most specific first. `entry` beats `file` for a LogScan hit: the log file
// is where it was seen, the entry is what was seen.
const SUBJECT_KEYS = ["process_name", "entry", "file", "image_file", "filename", "path", "command"];

// Of those, the ones whose value is a filesystem path (or a process name), so the title can show just
// the leaf. `entry` and `command` are free text and stay whole.
const PATH_KEYS = new Set(["process_name", "file", "image_file", "filename", "path"]);

// Rendered into the [details] panel, in this order, when present. A curated list — a THOR ProcessCheck
// row carries ~80 columns and dumping them all is how a details panel becomes unreadable.
const DETAIL_KEYS = [
  "entry",
  "file",
  "image_file",
  "command",
  "process_name",
  "pid",
  "parent",
  "ppid",
  "owner",
  "image_owner",
  "type",
  "size",
  "sha256",
  "image_sha256",
  "md5",
  "image_md5",
  "created",
  "modified",
  "log_modified",
  "score",
];

function firstStr(row: Row, keys: readonly string[]): string {
  return firstEntry(row, keys)[1];
}

// The first populated key AND its value — the caller needs to know WHICH field answered, because a
// path and a log entry are shortened differently.
function firstEntry(row: Row, keys: readonly string[]): [string, string] {
  for (const k of keys) {
    const v = str(getCI(row, k)).trim();
    if (v) return [k, v];
  }
  return ["", ""];
}

function clip(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

/** A short, stable fingerprint of the WHOLE value — so a bounded key never loses its tail. */
function digest(s: string): string {
  return createHash("sha1").update(s).digest("hex").slice(0, 16);
}

const baseName = (s: string): string => s.trim().split(/[\\/]/).pop() || s.trim();

// Modules that report THOR's own scan lifecycle / app status, not the host. Shared with thorImport.ts,
// which drops them outright on the import button.
export const THOR_LIFECYCLE_MODULES: ReadonlySet<string> = new Set([
  "Init",
  "Startup",
  "Control",
  "ThorDB",
  "Report",
]);

// A ThorZIP artifact's `Debug` source lists THOR's own tool folder on the endpoint (changes.log, config,
// the licence file) — the scanner's install, not evidence. Matches the label decoded or still `%2F`-encoded.
const THOR_DEBUG_SOURCE = /thorzip[^/]*(?:\/|%2f)debug$/i;

/**
 * True for a row that describes the THOR scanner rather than the endpoint, so the Velociraptor path
 * drops it the way the THOR import button does (#2884): every row of a ThorZIP `Debug` source, and a
 * THOR row that is Info level AND from a lifecycle module. A lifecycle row above Info is kept — the
 * licence Notices reconcile the scanner's own totals and an Error says the scan failed — and so is
 * THOR's Info inventory from finding modules (Autoruns, ProcessCheck …), searchable in the super-timeline.
 */
export function isThorScannerNoise(row: unknown, artifact = ""): boolean {
  if (THOR_DEBUG_SOURCE.test(artifact.trim())) return true;
  if (!isObject(row)) return false;
  if (str(getCI(row, "level")).trim().toLowerCase() !== "info") return false;
  if (!THOR_LIFECYCLE_MODULES.has(str(getCI(row, "module")).trim())) return false;
  return !!getCI(row, "scanid") || !!getCI(row, "log_version") || /\bthor\b|thorzip/i.test(artifact);
}

// The fields that can name what THOR scanned. Every path-shaped one must be the collector's own.
const SUBJECT_LOCATION_KEYS = [
  "process_name",
  "image_name",
  "image_file",
  "image_path",
  "file",
  "filename",
  "filepath",
  "path",
];

/**
 * Is this finding's SUBJECT the collector's own tooling (#3754): its client exe or a file in its
 * anchored Tools tree? Only then may the row carry `origin: "collector"`, which the settle tagger
 * honours — so the claim is narrow. A log-entry or command finding never qualifies (its `file` is the
 * log the line came from, and a command line is not a location); every path-shaped candidate field —
 * every field describe() may name as the subject included — must agree; and a bare name must be the
 * basename of one of them. A `\Velociraptor\` folder elsewhere or a sample-corpus
 * folder is a name an intruder can pick (#720): those are demoted to Info but stay raisable.
 * `get` reads one field: the THOR importer reads its own lower-case keys exactly, the Velociraptor
 * path reads case-insensitively like the rest of thorFields (#3760).
 */
export function isCollectorOwnedSubject(row: Row, get: (r: Row, k: string) => unknown = getCI): boolean {
  if (str(get(row, "entry")).trim() || str(get(row, "command")).trim()) return false;
  const values = SUBJECT_LOCATION_KEYS.map((k) => str(get(row, k)).trim()).filter(Boolean);
  const paths = values.filter((v) => /[\\/]/.test(v));
  if (paths.length === 0) return false;
  if (!paths.every((p) => isCollectorClientExePath(p) || isCollectorToolTreePath(p))) return false;
  const names = new Set(paths.map((p) => (p.split(/[\\/]/).pop() ?? "").toLowerCase()));
  return values.every((v) => /[\\/]/.test(v) || names.has(v.toLowerCase()));
}

export interface ThorFields {
  severity: Severity;
  description: string; // the row TITLE — deliberately free of " - " (see dashboard-text.js splitEventTitle)
  detail: string; // the [details] panel body — rendered from the event's `message`
  aggKey: string;
  mitre: string[];
  path?: string;
  sha256?: string;
  md5?: string;
  processName?: string;
  parentName?: string;
  collectorOwned?: true; // the subject is the collector's own exe / Tools tree (#3760)
}

/**
 * Read one row as a THOR finding, or `undefined` when it is not one.
 *
 * `module` + `message` + `level` is what importDetect uses to claim a whole FILE for the THOR importer,
 * and for a file that is enough — the analyst chose it. A hunt is a MIXED row stream, so those three
 * common column names alone would relabel any custom artifact that logs `level: "Warning"` as THOR,
 * regrade it on THOR's scale and strip its artifact title. So a row must also prove it is THOR's:
 * either it carries THOR's own scan envelope (`scanid`/`log_version`, present on every line of its JSON
 * log — all 1081 rows of the reference scan have both), or it came from an artifact that names THOR.
 */
export function thorFields(
  row: unknown,
  ctx: { artifact?: string; host?: string } = {},
): ThorFields | undefined {
  if (!isObject(row)) return undefined;
  const r: Row = row;
  const module = str(getCI(r, "module")).trim();
  const message = str(getCI(r, "message")).trim();
  const levelWord = str(getCI(r, "level")).trim();
  if (!module || !message || !levelWord) return undefined;
  const isThorSource =
    !!getCI(r, "scanid") || !!getCI(r, "log_version") || /\bthor\b|thorzip/i.test(ctx.artifact ?? "");
  if (!isThorSource) return undefined;
  const level = LEVEL[levelWord.toLowerCase()];
  if (!level) return undefined;

  const [subjectKey, subject] = firstEntry(r, SUBJECT_KEYS);
  // A PATH shortens to its basename — "mimikatz.exe" identifies the finding better than 90 characters
  // of parent directories. Anything else (a log entry, a command line) is prose and must NOT be
  // basenamed: splitting a Defender log line on its backslashes leaves a fragment starting mid-word.
  // Kept LONG on purpose. Two Defender log lines routinely share a 300-character prefix — the same
  // base64 blob or command line — and differ only near the end, and correlate's exact-duplicate step
  // keys on the DESCRIPTION: clip it short and two distinct findings collapse into one row. The
  // dashboard truncates the title for display at its own limit and shows the rest in [details], so the
  // length costs nothing on screen and is what keeps the findings apart.
  const shortSubject = PATH_KEYS.has(subjectKey) ? baseName(subject) : oneLine(subject);
  // Graded here, BEFORE velociraptorImport demotes detection-tool locations, so that demote still wins.
  const mismatch = contentMismatch(r, level);
  const suffix = mismatch ? ` ${mismatch.note}` : "";
  const description =
    clip(
      `THOR ${levelWord} [${module}]: ${message}${shortSubject ? ` — ${shortSubject}` : ""}`.replace(
        / - /g,
        " — ",
      ),
      600 - suffix.length,
    ) + suffix;

  // IDENTITY vs CONTEXT. `path`/`sha256`/`md5` are what correlate.ts merges events on — step 1 unions
  // equal hashes, step 2 unions equal paths — so they must describe the SUBJECT of the finding and
  // nothing else. A LogScan row breaks that twice over: its `file` is the LOG the line was read from
  // (every hit in that log shares it) and its `sha256_1` is a file merely NAMED in the line. Handing
  // either over collapsed 18 distinct Defender detections and the mimikatz file finding into ONE
  // timeline row. Both still reach the analyst in `detail`, and the IOC scrape still harvests the
  // hashes — they simply stop being this event's identity.
  const subjectIsEntry = subjectKey === "entry";
  const path = subjectIsEntry
    ? undefined
    : firstStr(r, ["file", "image_file", "filepath", "image_path", "path"]) || undefined;
  const procName = firstStr(r, ["process_name", "image_name"]);
  const parent = firstStr(r, ["parent"]);
  const collectorOwned = isCollectorOwnedSubject(r);

  return {
    // The scanner's grade, with two changes. A Notice from a lifecycle module (the "Lite version" and
    // licence banners) is about the scanner, so it is Info (#2884) — the analyst chose a clean forensic
    // timeline over matching THOR's own "2 Notices" total; thorImport.ts drops those modules outright.
    // And a file whose content disagrees with its name goes up one level (#1966).
    severity:
      mismatch?.severity ?? (THOR_LIFECYCLE_MODULES.has(module) && level === "Medium" ? "Info" : level),
    description,
    detail: mismatch ? `${buildDetail(r)}\n${mismatch.note}` : buildDetail(r),
    // Keyed like thorImport.ts's dedup signature — module + message + SUBJECT + rule — plus the HOST,
    // as the generic Velociraptor key has always done. Without the subject, 39 different suspicious log
    // entries collapse into one "×39" row naming none of them; without the host, the same finding on
    // two endpoints collapses into one row attributed to whichever host was read first (aggregateEvents
    // keeps only the first event's asset), and the second machine's compromise vanishes.
    // The subject and rule are HASHED, not truncated, into the key. Slicing a fixed width off the
    // front discards exactly the tail that tells two long log entries apart, and aggregateEvents then
    // collapses them into one counted row — the loss this subject-aware key exists to prevent.
    // A copy on the collector's own tooling gets its own group (#3760): the aggregator takes origin
    // from a group's first row, so a marked and an unmarked copy must never share a key.
    aggKey: boundedAggKey(
      `${collectorOwned ? "thor-collector" : "thor"}|${ctx.host ?? ""}|${module}|${message}|${digest(subject + "|" + firstStr(r, ["rulename_1", "matched_1", "reason_1"]))}`.toLowerCase(),
    ),
    mitre: pickTechniques(r),
    ...(path ? { path } : {}),
    ...(subjectIsEntry ? {} : (hash(r, ["sha256", "image_sha256"], 64) ?? {})),
    ...(subjectIsEntry ? {} : (hash(r, ["md5", "image_md5"], 32) ?? {})),
    ...(procName ? { processName: baseName(procName) } : {}),
    ...(parent ? { parentName: baseName(parent) } : {}),
    ...(collectorOwned ? { collectorOwned: true as const } : {}),
  };
}

// ── Content vs name (#1966) ───────────────────────────────────────────────────────────────────────
// THOR names the file type it read from the magic bytes in its own `type` column, and logs the first
// 20 bytes as `firstbytes` ("<40 hex chars> / <ascii>"). An executable named invoice.pdf reached the
// timeline as a PDF because neither was read. THOR's `type` wins; the hex half is the fallback. The
// ASCII half is never read: EVTX's magic spells "ElfFile", so an ASCII /ELF/ test grades every event
// log as a Linux binary — ELF matches the hex 7f454c46 only.
type ContentClass = { label: string; exts: ReadonlySet<string>; extensionless?: boolean };
const PE: ContentClass = {
  label: "PE executable",
  exts: new Set("exe dll sys scr com cpl ocx drv efi mui ax acm tlb pyd winmd mun node msstyles".split(" ")),
};
const ELF: ContentClass = {
  label: "ELF executable",
  exts: new Set("so ko o bin elf out axf prx mod run".split(" ")),
  extensionless: true,
};
const ZIP: ContentClass = {
  label: "ZIP archive",
  exts: new Set(
    "zip docx xlsx pptx docm xlsm pptm dotx xltx jar apk war ear odt ods odp epub nupkg vsix whl xpi crx appx msix kmz 3mf xps oxps ipa aar".split(
      " ",
    ),
  ),
};
const PDF: ContentClass = { label: "PDF document", exts: new Set(["pdf", "ai"]) };
const SCRIPT: ContentClass = {
  label: "script",
  exts: new Set("sh bash zsh ksh csh py pl rb php js cgi awk tcl lua".split(" ")),
  extensionless: true,
};
const TYPE_CLASS: Record<string, ContentClass> = { EXE: PE, ELF, ZIP, PDF };
const HEX_MAGIC: [string, ContentClass][] = [
  ["4d5a", PE],
  ["7f454c46", ELF],
  ["504b0304", ZIP],
  ["25504446", PDF],
  ["2321", SCRIPT],
];
const SAFE_EXT = /^[a-z0-9]{1,8}$/;
const RAISE: Partial<Record<Severity, Severity>> = { Low: "Medium", Medium: "High", High: "Critical" };

function contentClass(type: string, firstbytes: string): ContentClass | undefined {
  const byType = TYPE_CLASS[type.trim().toUpperCase()];
  if (byType) return byType;
  const hex = firstbytes.trim().split(/[\s/]/)[0].toLowerCase();
  if (!/^[0-9a-f]+$/.test(hex)) return undefined;
  return HEX_MAGIC.find(([magic]) => hex.startsWith(magic))?.[1];
}

/**
 * The subject file's content disagrees with its extension: a fixed-vocabulary note and the severity
 * one level up (capped at Critical). `undefined` when they agree, when nothing says what the content
 * is, or for an Info row. Reads only the SUBJECT's own fields — `file`/`type`/`firstbytes`, or the
 * ProcessCheck image — never `firstbytes_N` (files named inside a LogScan/Autoruns row) or `archive_*`
 * (the container). The note carries no row text beyond an extension clipped to [a-z0-9]{1,8}.
 */
export function contentMismatch(
  row: unknown,
  severity: Severity,
): { note: string; severity: Severity } | undefined {
  if (!isObject(row) || severity === "Info") return undefined;
  const r: Row = row;
  if (str(getCI(r, "entry")).trim()) return undefined; // LogScan: `file` is the log, not the hit
  const prefix = str(getCI(r, "file")).trim() ? "" : "image_";
  const file = str(getCI(r, `${prefix}file`)).trim();
  if (!file) return undefined;
  const cls = contentClass(str(getCI(r, `${prefix}type`)), str(getCI(r, `${prefix}firstbytes`)));
  if (!cls) return undefined;
  const leaf = baseName(file);
  const dot = leaf.lastIndexOf(".");
  const ext = dot > 0 ? leaf.slice(dot + 1).toLowerCase() : "";
  const safe = SAFE_EXT.test(ext);
  if (safe && cls.exts.has(ext)) return undefined;
  if (!ext && cls.extensionless) return undefined;
  if (safe && cls === ELF && /^\d+$/.test(ext)) return undefined; // libfoo.so.1
  const name = safe ? `name says .${ext}` : "name has no recognised extension";
  return { note: `[content: ${cls.label}, ${name}]`, severity: RAISE[severity] ?? severity };
}

function hash(row: Row, keys: string[], len: number): { sha256: string } | { md5: string } | undefined {
  const v = firstStr(row, keys).toLowerCase();
  if (!new RegExp(`^[a-f0-9]{${len}}$`).test(v)) return undefined;
  return len === 64 ? { sha256: v } : { md5: v };
}

function oneLine(s: string): string {
  return s.replace(/\s+/g, " ").trim();
}

// MITRE technique ids out of THOR's tag/class fields (e.g. "T1059_001" in `tags_1`, "ATTACK.T1059").
function pickTechniques(row: Row): string[] {
  const blob = ["tags_1", "tags_2", "sigclass_1", "sigclass_2", "ref_1", "ref_2"]
    .map((k) => str(getCI(row, k)))
    .join(" ");
  const ids = new Set<string>();
  for (const m of blob.matchAll(/\bT(\d{4})[._](\d{3})\b|\bT(\d{4})\b/gi))
    ids.add(m[1] ? `T${m[1]}.${m[2]}` : `T${m[3]}`.toUpperCase());
  return [...ids];
}

// The [details] body: what THOR saw, then WHY it flagged it. Each reason keeps its own score and
// reference, because a single finding routinely fires several rules with very different weights.
function buildDetail(row: Row): string {
  const lines: string[] = [];
  for (const k of DETAIL_KEYS) {
    const v = oneLine(str(getCI(row, k)));
    if (v) lines.push(`${k}: ${v.slice(0, 400)}`);
  }
  for (let i = 1; i <= 4; i++) {
    const reason = oneLine(str(getCI(row, `reason_${i}`)));
    if (!reason) continue;
    const extra = [
      str(getCI(row, `rulename_${i}`)),
      str(getCI(row, `ref_${i}`)),
      str(getCI(row, `matched_${i}`)).slice(0, 120),
    ]
      .map((s) => oneLine(s))
      .filter(Boolean)
      .join(" | ");
    const score = str(getCI(row, `subscore_${i}`));
    lines.push(
      `reason ${i}: ${reason.slice(0, 300)}${extra ? ` (${extra})` : ""}${score ? ` [score ${score}]` : ""}`,
    );
  }
  return lines.join("\n");
}
