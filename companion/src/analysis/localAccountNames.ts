// What a log line about local accounts names: a new account or group, a changed password, a `sudo` or
// `su` command (#4239). The importers' keys ignore the numbers of a message, so two new accounts `svc-01`
// and `svc-02` were one row that named the first. signInCallerRows.ts keeps the rows apart by these names.
//
// A line is read only when a name in it, or the command of `sudo`, has a number: the message itself keeps
// all others apart (#4251). The command is free text, so no name is read after its start. Names are
// bounded, which also keeps the patterns linear on a hostile line.

/** A name with the text of the message before it, which finds its place in the row's description. */
export interface NameInText {
  text: string;
  before: string;
}

/** What the names of a counted row are. */
export type NameWord = "accounts" | "groups";

export interface LocalAccountNames {
  /** The name that a counted row counts. */
  account: NameInText;
  /** The other account or the group of the line, which keeps rows apart but is not counted. */
  other?: string;
  word: NameWord;
  /** The command of a `sudo` line that has a number in it, which keeps rows apart too. */
  command?: NameInText;
}

/** The part of the body from `start` to `end`, or undefined when it is empty. */
export const nameAt = (body: string, start: number, end: number): NameInText | undefined => {
  const text = body.slice(start, end).trim();
  return text ? { text, before: body.slice(0, start) } : undefined;
};

/** The names of a line: who it is about, the account that one acts as, and the group. */
interface LineNames {
  who?: NameInText;
  target?: NameInText;
  group?: string;
  command?: NameInText;
}

interface LineForm {
  program: RegExp;
  word?: NameWord;
  read: (body: string) => LineNames | null;
}

type NamePart = "who" | "target" | "group";

/** A reader for one pattern whose named groups are the parts of LineNames; it needs the `d` flag. */
const byPattern =
  (pattern: RegExp) =>
  (body: string): LineNames | null => {
    const at = pattern.exec(body)?.indices?.groups as Partial<Record<NamePart, [number, number]>> | undefined;
    if (!at) return null;
    const part = (name: NamePart): NameInText | undefined => at[name] && nameAt(body, ...at[name]);
    return { who: part("who"), target: part("target"), group: part("group")?.text };
  };

const SUDO_WHO_RE = /^\s*(\S.{0,255}?) : /;
const SUDO_FREE_TEXT_RE = / [;:] (?:ENV|COMMAND)=/; // from here the user of `sudo` writes the text
const SUDO_COMMAND_MARK = "COMMAND=";
const SUDO_TARGET_MARK = " USER=";

/** The text after `COMMAND=`; an environment that the user set stands before that, and is part of it. */
function sudoCommand(body: string, fieldsEnd: number): NameInText | undefined {
  const free = fieldsEnd + " ; ".length;
  const start = body.startsWith(SUDO_COMMAND_MARK, free) ? free + SUDO_COMMAND_MARK.length : free;
  return nameAt(body, start, body.length);
}

/** `svc-01 : TTY=pts/0 ; PWD=/srv ; USER=root ; COMMAND=/usr/bin/id` */
function sudoNames(body: string): LineNames | null {
  const fieldsEnd = body.search(SUDO_FREE_TEXT_RE);
  const who = SUDO_WHO_RE.exec(body);
  if (fieldsEnd < 0 || !who) return null;
  const whoEnd = who[0].length - " : ".length;
  if (whoEnd > fieldsEnd) return null;
  const fields = body.slice(0, fieldsEnd);
  const mark = fields.lastIndexOf(SUDO_TARGET_MARK); // the working folder stands before the real one
  const start = mark + SUDO_TARGET_MARK.length;
  const end = fields.indexOf(" ;", start);
  return {
    who: nameAt(body, whoEnd - who[1].length, whoEnd),
    target: mark < 0 ? undefined : nameAt(body, start, end < 0 ? fieldsEnd : end),
    command: sudoCommand(body, fieldsEnd),
  };
}

const SUDO_RE = /^sudo$/i;
const SU_RE = /^su(?:-l)?$/i;
const ACCOUNT_TOOL_RE =
  /^(?:useradd|adduser|newusers|usermod|userdel|deluser|groupadd|addgroup|groupmod|groupdel|delgroup|groupmems|gpasswd|passwd|chpasswd)$/i;
const ANY_RE = /^/;

const LINE_FORMS: readonly LineForm[] = [
  { program: SUDO_RE, read: sudoNames },
  { program: ACCOUNT_TOOL_RE, read: byPattern(/^new user: name=(?<who>[^,]{1,256})(?:,|$)/di) },
  {
    program: ACCOUNT_TOOL_RE,
    word: "groups",
    read: byPattern(/^(?:new group|group added to \S{1,256}): name=(?<who>[^,]{1,256})(?:,|$)/di),
  },
  {
    program: ACCOUNT_TOOL_RE,
    read: byPattern(
      /^(?:add|delete) '(?<who>[^']{1,256})' (?:to|from) (?:shadow )?group '(?<group>[^']{1,256})'/di,
    ),
  },
  {
    program: ACCOUNT_TOOL_RE,
    read: byPattern(/^(?:change|delete|lock|unlock) user '(?<who>[^']{1,256})'/di),
  },
  { program: ANY_RE, read: byPattern(/^pam_[^\s()]+\([^()]*\): password changed for (?<who>.{1,256})$/di) },
  {
    program: ANY_RE,
    read: byPattern(
      /^pam_[^\s()]+\([^()]*\): session opened for user (?<target>[^()]{1,256}?)(?:\(uid=\d+\))? by (?<who>[^()]{1,256})\(uid=\d+\)$/di,
    ),
  },
  {
    program: SU_RE,
    read: byPattern(/^(?:FAILED SU )?\(to (?<target>[^)]{1,256})\) (?<who>.{1,256}) on \S+$/di),
  },
  {
    program: SU_RE,
    read: byPattern(/^(?:FAILED|Successful) su for (?<target>.{1,256}?) by (?<who>.{1,256})$/di),
  },
  // The tty line of an older `su`: `+ /dev/pts/0 caller:target`, `-` for a refused one.
  { program: SU_RE, read: byPattern(/^[+-] \S+ (?<who>[^:\s]{1,256}):(?<target>[^:\s]{1,256})$/d) },
];

const hasNumber = (name: string | undefined): boolean => /\d/.test(name ?? "");

/** The accounts of a line whose names are read, or null when no name in it has a number. */
function numberedNames({ who, target, group }: LineNames, word: NameWord): LocalAccountNames | null {
  if (!who) return null;
  // One account that acts as many numbered ones is one row, which counts those.
  if (target && hasNumber(target.text) && !hasNumber(who.text))
    return { account: target, other: who.text, word };
  const other = target?.text ?? group;
  if (!hasNumber(who.text) && !hasNumber(other)) return null;
  return { account: who, ...(other ? { other } : {}), word };
}

/**
 * The accounts that a line about local accounts names, and the numbered command of a `sudo` line. Null
 * for any other line, and with no number.
 */
export function localAccountNames(app: string, body: string): LocalAccountNames | null {
  for (const { program, word = "accounts", read } of LINE_FORMS) {
    const names = program.test(app) ? read(body) : null;
    if (!names?.who) continue;
    const { who, target, command } = names;
    const numbered = numberedNames(names, word);
    if (!command || !hasNumber(command.text)) return numbered;
    const own = { account: who, ...(target ? { other: target.text } : {}), word };
    return { ...(numbered ?? own), command };
  }
  return null;
}
