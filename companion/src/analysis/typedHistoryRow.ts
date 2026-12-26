// A Velociraptor row that holds one line of a shell history file: a PowerShell console history (#4220),
// or a Linux / macOS shell history (#4229). The line gets the grade of the imported history file.
//
// The file is known by its PATH. Linux.Sys.BashHistory also collects .python_history and .mysql_history,
// and can be pointed at .bashrc: those hold no typed shell commands, so the artifact name proves nothing.

import { boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import {
  isHistoryTimeLine,
  isShellHistoryFile,
  shellHistoryGrade,
  typedCommand,
} from "./bashHistoryImport.js";
import { psHistoryRowGrade } from "./psConsoleHistory.js";
import { firstStr, getCI, str } from "./siemFieldPick.js";
import { oneLine, worst, type MappedEvent } from "./siemImport.js";
import { typedHistoryAggKey } from "./veloAggKeys.js";
import { capWithHostSuffix, withHostSuffix } from "./velociraptorTitle.js";

type Row = Record<string, unknown>;

const ACCOUNT_MAX = 64;
const HOME_DIR = /(?:^|\/)(?:home|Users)\/([^/]+)\//;
const ROOT_HOME = /(?:^|\/)root\//;

/** The account whose home folder holds the file, or "" when the path names none. */
function accountOfPath(path: string): string {
  const unix = path.replace(/\\/g, "/");
  const name = HOME_DIR.exec(unix)?.[1] ?? (ROOT_HOME.test(unix) ? "root" : "");
  return stripNoteBrackets(oneLine(name)).slice(0, ACCOUNT_MAX);
}

// The row's length limit, the same as every generic Velociraptor row.
const DESCRIPTION_MAX = 600;

/**
 * The text of a typed row. A short one is left as it is in cases already stored. A long one ends in the
 * digest of the whole text, before the host, and carries the full command: a plain cut made two commands
 * that differ near the end read the same, and correlation joins those (#4259).
 */
function typedText(full: string, command: string, host: string): Partial<MappedEvent> {
  if (withHostSuffix(full, host).length <= DESCRIPTION_MAX) return {};
  // The longer suffix is reserved: the cut can remove the " - " or the host name that chose the shorter one.
  const room = DESCRIPTION_MAX - (host ? ` - @ ${host}`.length : 0);
  return {
    description: capWithHostSuffix(boundedTextTo(full, room), host, DESCRIPTION_MAX),
    commandLine: command,
  };
}

/**
 * The event of a typed line, with the grade and techniques of its command; any other row unchanged. It
 * only raises. A typed line is one row per exact line, because the generic key folds digits and would keep
 * the address of one command only; at Info too, since the tagger can raise the row later (#4259). The key
 * holds what the row SHOWS and no more: a second import is matched on the text, so two rows that read the
 * same would become three. A Linux row above Info therefore names its account; the PowerShell text stays as
 * older cases hold it. An Info key leaves out the zsh time, and a bash time line keeps the generic key, so
 * the times of a history do not become a row each.
 */
export function withTypedHistory(m: MappedEvent, row: Row, artifact: string, host: string): MappedEvent {
  const line = str(getCI(row, "Line")).trim();
  if (!line) return m;
  const path = firstStr(row, ["OSPath", "FullPath"]);
  const powershell = psHistoryRowGrade(row, artifact);
  const typed = powershell ?? (isShellHistoryFile(path) ? shellHistoryGrade(line) : null);
  if (!typed) return m;

  const severity = worst(m.severity, typed.severity);
  const graded = { ...m, severity, mitre: [...new Set([...m.mitre, ...typed.mitre])] };
  const lead = `Velociraptor${artifact ? ` [${artifact}]` : ""}`;
  // Another tool's finding that came through the artifact keeps its own text and identity.
  if (!m.description.startsWith(`${lead}: `) || isHistoryTimeLine(line)) return graded;

  const account = powershell || severity === "Info" ? "" : accountOfPath(path);
  const shown = account ? `${lead} [${account}]` : lead;
  const command = powershell ? oneLine(line) : typedCommand(oneLine(line));
  const full = `${shown}: ${oneLine(line)}`;
  return {
    ...graded,
    aggKey: typedHistoryAggKey(host, shown, severity === "Info" ? command : oneLine(line)),
    description: `${shown}${m.description.slice(lead.length)}`,
    ...typedText(full, command, host),
  };
}
