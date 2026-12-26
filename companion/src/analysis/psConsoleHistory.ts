// Grades a line of a PowerShell console history (PSReadLine's ConsoleHost_history.txt) like a command in
// a PowerShell transcript (#4220). Two importers read these lines: the shell-history file importer, and
// Velociraptor for rows its PSReadline artifacts collected.
//
// Only for a PowerShell history. These tables read a command line of a Windows host, and flag ordinary
// lines of a Linux shell (`iex -S mix`, `docker run -e /usr/local/share/...`).

import { firstStr, getCI, str } from "./siemFieldPick.js";
import type { Severity } from "./stateTypes.js";
import { STRONG_CMD, scriptBlockSignal, tradecraftSignal } from "./tradecraftRules.js";

export interface PsHistoryGrade {
  severity: Severity;
  mitre: string[];
}

type Row = Record<string, unknown>;

const PS_HISTORY_FILE = /consolehost_history\.txt$/i;
const PS_HISTORY_ARTIFACT = /psreadline/i;
const CREDENTIAL_DUMPING = "T1003";
/** The parts of STRONG_CMD that clear logs or delete backups. They read no credential. */
const NOT_CREDENTIAL_ACCESS =
  /vssadmin\s+delete|wbadmin\s+delete|wevtutil\s+cl\b|fsutil\s+usn\s+deletejournal/gi;

/** True for the name or path of a PowerShell console history file, with any prefix before the name. */
export function isPsHistoryFile(name: string): boolean {
  return PS_HISTORY_FILE.test(name.trim());
}

/**
 * scriptBlockSignal labels every STRONG_CMD match as credential dumping, log clearing included. Here the
 * label stays only when the line has another reason for it: the rest of the line, or a tradecraft rule.
 */
function isCredentialDumping(line: string): boolean {
  if (STRONG_CMD.test(line.replace(NOT_CREDENTIAL_ACCESS, " "))) return true;
  return tradecraftSignal("", line)?.mitre.includes(CREDENTIAL_DUMPING) ?? false;
}

/** The grade a transcript gives this command, and its techniques. */
export function psHistoryGrade(line: string): PsHistoryGrade {
  const signal = scriptBlockSignal(line);
  if (!signal) return { severity: "Info", mitre: [] };
  const severity: Severity =
    signal.weight === "strong" ? "High" : signal.weight === "weak" ? "Medium" : "Info";
  const mislabelled = signal.mitre.includes(CREDENTIAL_DUMPING) && !isCredentialDumping(line);
  return { severity, mitre: signal.mitre.filter((id) => !(mislabelled && id === CREDENTIAL_DUMPING)) };
}

/** True for a Velociraptor row that holds one typed line of a PowerShell console history. */
export function isPsHistoryRow(row: Row, artifact: string): boolean {
  if (!str(getCI(row, "Line")).trim()) return false;
  return PS_HISTORY_ARTIFACT.test(artifact) || isPsHistoryFile(firstStr(row, ["OSPath", "FullPath"]));
}

/** The grade of such a row, or null when the row is not one. */
export function psHistoryRowGrade(row: Row, artifact: string): PsHistoryGrade | null {
  return isPsHistoryRow(row, artifact) ? psHistoryGrade(str(getCI(row, "Line"))) : null;
}
