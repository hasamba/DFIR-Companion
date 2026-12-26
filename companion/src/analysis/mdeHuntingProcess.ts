import type { Severity } from "./stateTypes.js";
import { getCI, isSuspiciousCmd } from "./siemImport.js";
import { boundedTextTo } from "./aggKey.js";
import { RECORDED_COMMAND_RULES, tradecraftSignal } from "./tradecraftRules.js";
import { readField, shown } from "./mdeHuntingFields.js";
import { isDefenderCollectionStart, type ProcessStart } from "./winProcessBaseline.js";

// The process and object a Defender XDR advanced-hunting row is about, and the grades that read
// them (#3707): Defender antivirus detections, known offensive tools running, and esentutl copying
// a credential store. These live in the importer, not only in tags.yaml, because the importer caps
// its output at DFIR_MAX_EVENTS groups and keeps the most severe first — a detection still graded
// Low at that point is evicted before the tagger ever runs (the late attack-window Mimikatz
// detections in #3707 never reached the timeline for exactly that reason).
//
// The #3707 grades key on the process IMAGE (exact basename), the object path or a registry key —
// never on a tool name that only appears in free text. A created process's own command line is
// graded separately by the shared command tables (#3744), exactly as a Sysmon row is, so there a
// command line naming "rubeus" grades the way tradecraftRules.ts says. "Created" covers
// ProcessCreated and the DeviceEvents ProcessCreatedUsingWmiQuery row (#3745): Microsoft's schema
// gives that row the created process's FileName / FolderPath / ProcessCommandLine, with the
// Initiating* columns describing the WMI host (WmiPrvSE) — so it reads exactly like ProcessCreated.

type Row = Record<string, unknown>;

export interface MdeProcessView {
  /** The acting process image: the created process for a process creation, else the initiating one. */
  processName: string;
  parentName: string;
  commandLine: string;
  /** The parent's own command line, on a process creation only. */
  parentCommandLine: string;
  /** AccountSid: on a process creation, the account the new process runs as. */
  accountSid: string;
  /** The object the row touched: a file / loaded image path, else a registry key. */
  path: string;
  /** The object's bare file name (FileName), for the description. */
  fileName: string;
  /** A Defender threat name (`HackTool:Win32/Mimikatz!pz`), from ThreatName or a Description. */
  threat: string;
  /** The AdditionalFields Description text, kept whole for the row's message. */
  detail: string;
  /** The command a PowerShellCommand row records (#4161); `commandLine` is the process that ran it. */
  recordedCommand: string;
}

export interface Grade {
  severity: Severity;
  mitre: string[];
}

// ProcessCreated, and ProcessCreatedUsingWmiQuery (a process started through WMI, #3745).
const PROCESS_CREATED_RE = /^processcreated(?:usingwmiquery)?$/i;

/** True for a row that records a process START; every other row only names who acted. */
export function isProcessCreation(action: string): boolean {
  return PROCESS_CREATED_RE.test(action);
}

const POWERSHELL_COMMAND_RE = /^powershellcommand$/i;
const ANTIVIRUS_DETECTION_RE = /^antivirusdetection/i;
// Defender family prefixes. The potentially-unwanted families grade Medium, everything else High.
const THREAT_RE =
  /\b((?:HackTool|VirTool|Trojan|TrojanDownloader|TrojanDropper|TrojanSpy|Backdoor|Ransom|Exploit|Behavior|PWS|Worm|Virus|Spyware|PUA|PUADlManager|PUAMiner|App|Program|SoftwareBundler|BrowserModifier):[A-Za-z0-9_]+\/[^\s'",;]+)/;
const UNWANTED_FAMILY_RE = /^(?:PUA\w*|App|Program|SoftwareBundler|BrowserModifier):/i;

interface ToolDef {
  severity: Severity;
  mitre: string[];
  /** A legitimate product shipping the same file name, recognised by its install path. */
  benignPath?: RegExp;
}

// Exact image basenames, lowercase. SharpHound is collection (discovery), so Medium. A Map, not an
// object literal: the key is evidence-derived, and a file named `constructor` must not resolve.
const OFFENSIVE_TOOLS: ReadonlyMap<string, ToolDef> = new Map<string, ToolDef>([
  ["rubeus.exe", { severity: "High", mitre: ["T1558"] }],
  // Certify The Web, an ACME client common on IIS servers, also ships a certify.exe.
  ["certify.exe", { severity: "High", mitre: ["T1649"], benignPath: /certify ?the ?web/i }],
  ["mimikatz.exe", { severity: "High", mitre: ["T1003"] }],
  ["secretsdump.exe", { severity: "High", mitre: ["T1003"] }],
  ["secretsdump.py", { severity: "High", mitre: ["T1003"] }],
  ["sharphound.exe", { severity: "Medium", mitre: ["T1087.002"] }],
]);

const HIVE_FILE_RE = /\\config\\(?:sam|system|security)(?![\w.])/i;
const HIVE_KEY_RE = /^(?:hkey_local_machine|hklm)\\(?:sam|security)(?:\\|$)/i;
const NTDS_RE = /\bntds\.dit\b/i;
const VSS_SWITCH_RE = /(?:^|\s)[/-]vss(?=\s|$)/i;

function str(row: Row, name: string): string {
  const v = readField(row, name);
  return typeof v === "string" ? v.trim() : v == null ? "" : String(v).trim();
}

/** `folder` when it already ends in `file`, else the two joined; whichever exists otherwise. */
function fullPath(folder: string, file: string): string {
  if (!folder) return file;
  if (!file || folder.toLowerCase().endsWith(file.toLowerCase())) return folder;
  return `${folder.replace(/[\\/]+$/, "")}\\${file}`;
}

export function baseName(path: string): string {
  return (path.split(/[\\/]/).pop() ?? "").toLowerCase();
}

function threatOf(row: Row, af: Row, detail: string): string {
  const named = str(row, "ThreatName") || String(getCI(af, "ThreatName") ?? "").trim();
  if (named) return named;
  return THREAT_RE.exec(detail)?.[1] ?? "";
}

/** AdditionalFields.Command of a PowerShellCommand row; "" for every other row. */
function recordedCommandOf(action: string, af: Row): string {
  const command = POWERSHELL_COMMAND_RE.test(action) ? getCI(af, "Command") : undefined;
  return typeof command === "string" ? command.trim() : "";
}

/**
 * The recorded command as a span of the row's text. Its brackets are swapped, so it can neither close
 * the span nor write a note, and a command that is cut keeps a digest of the whole. correlateSpans.ts
 * lists the span: a URL folder or a path in a command is no artifact of the row.
 */
export function recordedCommandSpan(view: MdeProcessView, max: number): string {
  return `[ran: ${boundedTextTo(shown(view.recordedCommand, Infinity), max)}]`;
}

export function processViewOf(row: Row, action: string, af: Row): MdeProcessView {
  const created = PROCESS_CREATED_RE.test(action);
  const fileName = str(row, "FileName");
  const objectPath = fullPath(str(row, "FolderPath"), fileName);
  const initiating = fullPath(str(row, "InitiatingProcessFolderPath"), str(row, "InitiatingProcessFileName"));
  const detail = String(getCI(af, "Description") ?? "").trim();
  return {
    processName: created ? objectPath : initiating,
    parentName: created ? initiating : str(row, "InitiatingProcessParentFileName"),
    commandLine: created ? str(row, "ProcessCommandLine") : str(row, "InitiatingProcessCommandLine"),
    parentCommandLine: created ? str(row, "InitiatingProcessCommandLine") : "",
    accountSid: str(row, "AccountSid"),
    path: objectPath || str(row, "RegistryKey"),
    fileName,
    threat: threatOf(row, af, detail),
    detail,
    recordedCommand: recordedCommandOf(action, af),
  };
}

function antivirusGrade(action: string, view: MdeProcessView): Grade | null {
  if (view.threat) {
    return { severity: UNWANTED_FAMILY_RE.test(view.threat) ? "Medium" : "High", mitre: [] };
  }
  return ANTIVIRUS_DETECTION_RE.test(action) ? { severity: "High", mitre: [] } : null;
}

function toolGrade(view: MdeProcessView): Grade | null {
  const running = OFFENSIVE_TOOLS.get(baseName(view.processName));
  if (running && !running.benignPath?.test(view.processName)) {
    return { severity: running.severity, mitre: [...running.mitre] };
  }
  // The tool as the row's OBJECT (written, loaded, scanned) but not the acting process: Medium,
  // whatever the action — the same grade tags.yaml's offensive_tool_on_disk gives it.
  const object = OFFENSIVE_TOOLS.get(baseName(view.path));
  if (object && !object.benignPath?.test(view.path)) return { severity: "Medium", mitre: [] };
  return null;
}

function esentutlGrade(view: MdeProcessView): Grade | null {
  if (baseName(view.processName) !== "esentutl.exe") return null;
  const targets = [view.commandLine, view.path];
  if (targets.some((t) => NTDS_RE.test(t))) return { severity: "High", mitre: ["T1003.003"] };
  if (targets.some((t) => HIVE_FILE_RE.test(t)) || HIVE_KEY_RE.test(view.path)) {
    return { severity: "High", mitre: ["T1003.002"] };
  }
  return VSS_SWITCH_RE.test(view.commandLine) ? { severity: "Medium", mitre: ["T1006"] } : null;
}

function startOf(view: MdeProcessView): ProcessStart {
  return {
    image: view.processName,
    commandLine: view.commandLine,
    parentImage: view.parentName,
    parentCommandLine: view.parentCommandLine,
    accountSid: view.accountSid,
  };
}

const WEIGHT_SEVERITY: Readonly<Record<"strong" | "weak", Severity>> = { strong: "High", weak: "Medium" };

// The created process's command line through the shared tables Sysmon and CrowdStrike rows go
// through (#3744): shadow-copy / backup deletion, encoded PowerShell, a user-writable image path.
// Process creations only (PROCESS_CREATED_RE) — on every other action type the command line is the
// INITIATING process's, and grading there would raise every file, registry and network row that
// process produced.
// MITRE comes from tradecraftSignal alone: isSuspiciousCmd carries no technique, and siemImport's
// T1003 default would call a `wbadmin delete backup` credential dumping.
// Defender's own collection starts (#4165) lose only the weak isSuspiciousCmd grade.
function commandLineGrade(action: string, view: MdeProcessView): Grade | null {
  if (!PROCESS_CREATED_RE.test(action)) return null;
  const tc = tradecraftSignal(view.processName, view.commandLine);
  const graded = isSuspiciousCmd(view.processName, view.commandLine);
  const susp = graded === "weak" && isDefenderCollectionStart(startOf(view)) ? null : graded;
  const weight = tc?.weight === "strong" || susp === "strong" ? "strong" : tc || susp ? "weak" : null;
  return weight ? { severity: WEIGHT_SEVERITY[weight], mitre: [...(tc?.mitre ?? [])] } : null;
}

// The recorded command through two rule lists alone (#4161): a Defender exclusion that was added, and
// shadow copies that were deleted. The other command tables are not run on it.
function recordedCommandGrade(view: MdeProcessView): Grade | null {
  if (!view.recordedCommand) return null;
  const tc = tradecraftSignal("powershell.exe", view.recordedCommand, RECORDED_COMMAND_RULES);
  return tc ? { severity: WEIGHT_SEVERITY[tc.weight], mitre: tc.mitre } : null;
}

/** Every #3707 grade that matches this row; the caller keeps the most severe and unions MITRE. */
export function offensiveGrades(action: string, view: MdeProcessView): Grade[] {
  return [
    antivirusGrade(action, view),
    toolGrade(view),
    esentutlGrade(view),
    commandLineGrade(action, view),
    recordedCommandGrade(view),
  ].filter((g): g is Grade => g !== null);
}
