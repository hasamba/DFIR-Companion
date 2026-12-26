// A Velociraptor row that holds one line of a shell history file: a PowerShell console history (#4220),
// or a Linux / macOS shell history (#4229). The line gets the grade of the imported history file.
//
// The file is known by its PATH. Linux.Sys.BashHistory also collects .python_history and .mysql_history,
// and can be pointed at .bashrc: those hold no typed shell commands, so the artifact name proves nothing.

import { boundedDescription, stripNoteBrackets } from "./aggKey.js";
import { heredocFollower } from "./anonSecretHeredoc.js";
import {
  historyLineTime,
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

/** What the lines before one row's line say about it. */
export interface HistoryLine {
  /** The typed time of the line, or undefined when the history gives the line none. */
  time?: string;
  /** The label of a line that a here-document gives to chpasswd, or "" (#4290). */
  inputOf: string;
}

export type HistoryClock = (row: Row, host: string) => HistoryLine;

/**
 * Reads one parse row by row, in file order (#4275). A line's own time wins. A bash time line is held
 * for the next line of the same file on the same computer only. A here-document for chpasswd is followed
 * the same way, over the lines of one file; a time line or a blank line does not end it (#4290).
 */
export function historyClock(): HistoryClock {
  const held = new Map<string, string>();
  const documents = new Map<string, ReturnType<typeof heredocFollower>>();
  return (row, host) => {
    const line = str(getCI(row, "Line")).trim();
    const path = firstStr(row, ["OSPath", "FullPath"]);
    if (!line || !isShellHistoryFile(path)) return { inputOf: "" };
    // The path names the account.
    const key = `${host}\n${path}`;
    const before = held.get(key);
    held.delete(key);
    const own = historyLineTime(line);
    if (isHistoryTimeLine(line)) {
      if (own !== undefined) held.set(key, own);
      return { time: own ?? before, inputOf: "" };
    }
    const follow = documents.get(key) ?? heredocFollower();
    documents.set(key, follow);
    return { time: own ?? before, inputOf: follow(typedCommand(oneLine(line))) };
  };
}

// The row's length limit, the same as every generic Velociraptor row.
const DESCRIPTION_MAX = 600;

/**
 * The text of a typed row. A short one is left as it is in cases already stored. A long one ends in the
 * digest of the whole text, before the host, and carries the full command: a plain cut made two commands
 * that differ near the end read the same, and correlation joins those (#4259).
 */
function typedText(full: string, command: string, host: string, max: number): Partial<MappedEvent> {
  if (withHostSuffix(full, host).length <= max) return {};
  // The longer suffix is reserved: the cut can remove the " - " or the host name that chose the shorter one.
  const room = max - (host ? ` - @ ${host}`.length : 0);
  return {
    description: capWithHostSuffix(boundedDescription(full, room), host, max),
    commandLine: command,
  };
}

/**
 * The event of a typed line, with the grade and techniques of its command; any other row unchanged. The
 * grade only goes up. `history` (historyClock) gives the typed time, which replaces the row's time, and
 * the here-document label, which stands before the line and takes none of its room. A typed line is one row per exact line, because the generic key folds digits and would keep
 * the address of one command only; at Info too, since the tagger can raise the row later (#4259). The key
 * holds what the row SHOWS and no more: a second import is matched on the text, so two rows that read the
 * same would become three. Every row therefore names the account of its file, at Info and in a PowerShell
 * history too: rows of two accounts never fold (#4275). An Info key leaves out the zsh time, and a bash time line keeps the generic key, so
 * the times of a history do not become a row each.
 */
export function withTypedHistory(
  m: MappedEvent,
  row: Row,
  artifact: string,
  host: string,
  history: HistoryLine,
): MappedEvent {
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
  if (!m.description.startsWith(`${lead}: `)) return graded;
  const { time, inputOf } = history;
  const timed = time === undefined ? graded : { ...graded, timestamp: time };
  if (isHistoryTimeLine(line)) return timed;

  const account = accountOfPath(path);
  const shown = account ? `${lead} [${account}]` : lead;
  const command = powershell ? oneLine(line) : typedCommand(oneLine(line));
  const full = `${shown}: ${inputOf}${oneLine(line)}`;
  return {
    ...timed,
    aggKey: typedHistoryAggKey(host, shown, severity === "Info" ? command : oneLine(line)),
    description: `${shown}: ${inputOf}${m.description.slice(lead.length + 2)}`,
    // The stored copy keeps the label too: a renderer prints it, and alone nothing marks the password.
    ...typedText(full, `${inputOf}${command}`, host, DESCRIPTION_MAX + inputOf.length),
  };
}
