// Passwords that a command takes by their place or after a short option (#4256): net user <name>
// <password>, sshpass -p <password>, curl -u <user>:<password>, redis-cli -a <password>, sqlplus
// <user>/<password>@<database>. The option or the place says nothing without the program, so it counts
// only in that program's command. Part of the one-way secret pass (anonSecrets.ts).
//
// The scan goes on behind the words a command gave, so no text is read again for each program name: case
// text is attacker-influenced.
//
// PURE — no I/O.

import type { Span } from "./anonSecretValues.js";
import { insideQuotes, isQuoted, replaceSpans, wordsAt, type Word } from "./anonSecretWords.js";

/** The passwords of one command, and where the scan goes on. */
export interface Found {
  spans: Span[];
  end: number;
}

const PROGRAMS = "net1?|sshpass|curl|redis-cli|sqlplus";
const ANY_PROGRAM = /net|sshpass|curl|redis-cli|sqlplus|…/i;
// A name after a JSON-escaped line break (\nnet) is a word of its own. "… user" is a `net user` whose
// program was dropped from a stored row.
const PROGRAM_RE = new RegExp(
  `(?:(?<![\\w.-])|(?<=\\\\[nrt]))(?:(${PROGRAMS})(?:\\.exe)?(?:\\\\?["'])?(?=[ \\t])|…["']?(?=[ \\t]+user[ \\t]))`,
  "gi",
);
const PROGRAM_WORD = new RegExp(`^(?:${PROGRAMS})(?:\\.exe)?$`, "i");

// What ends a `net user` or `net use` command inside a stored row or a sentence: " - NewProcessName=",
// " @ host", "(512b)".
export const ROW_END = /^(?:[-@—→]$|[([#{])/;
// What stands in front of a program name that starts a command.
export const COMMAND_START = /(?:^|[\\/"'=;|&(:{>…]\s*|\/[ck]\s+|\s-(?:command|c)\s+|\n\s*)$/i;

interface NetUser {
  names: Word[]; // the words that are no switch
  switched: boolean; // a switch stands with them
  late: boolean; // a switch stands behind the second one
  end: number;
}

/** The words of the `net user` at `at`, or null when it is another `net` command. */
function readNetUser(text: string, at: number): NetUser | null {
  const read: NetUser = { names: [], switched: false, late: false, end: at };
  let isUser = false;
  for (const word of wordsAt(text, at)) {
    const written = text.slice(word.from, word.after);
    if (!isUser) {
      if (!/^user$/i.test(written)) return null;
      isUser = true;
    } else if (!isQuoted(word) && ROW_END.test(written)) {
      break;
    } else if (/^\/[a-z]/i.test(written)) {
      read.switched = true;
      read.late ||= read.names.length > 1;
    } else {
      read.names.push(word);
    }
    read.end = word.after;
    if (read.names.length > 2) break;
  }
  return isUser ? read : null;
}

/** `net user <name> <password>`; `sure` when the program is certain, so the text is no sentence. */
function netUser(text: string, at: number, nameAt: number, sure: boolean): Found {
  const read = readNetUser(text, at);
  if (!read) return { spans: [], end: at };
  const none = { spans: [], end: read.end };
  const word = read.names[1];
  const value = word ? text.slice(word.start, word.end) : "";
  if (!word || /^\*+$/.test(value)) return none; // "*" asks for the password
  // "used net user for discovery" is a sentence.
  const isProse = (): boolean =>
    /^[a-z]+[.,:]?$/.test(value) && !COMMAND_START.test(text.slice(Math.max(0, nameAt - 16), nameAt));
  const whole = read.names.length === 2;
  if (!read.late && !(whole && (read.switched || sure || !isProse()))) return none;
  let end = word.end;
  if (!isQuoted(word)) while (end > word.start + 1 && /[)\]},]/.test(text[end - 1])) end -= 1;
  return { spans: [[word.start, end]], end: read.end };
}

/** `sshpass -p <password> ssh -p 2222 ...`: only the options directly after sshpass are its own. */
function sshpass(text: string, at: number): Found {
  let next: "password" | "other" | null = null;
  let end = at;
  for (const word of wordsAt(text, at)) {
    const value = text.slice(word.start, word.end);
    if (next === "password") return { spans: [[word.start, word.end]], end: word.after };
    if (next === null && (isQuoted(word) || !value.startsWith("-"))) break;
    end = word.after;
    if (next === "other") next = null;
    else if (value === "-p") next = "password";
    else if (value.startsWith("-p"))
      return { spans: [insideQuotes(text, word.start + 2, word.end)], end: word.after };
    else if (/^-[Pfd]$/.test(value)) next = "other";
  }
  return { spans: [], end };
}

interface OptionRule {
  /** The option, alone or in front of its value. */
  option: RegExp;
  /** The password inside the value of that option, or null. */
  password: (text: string, value: Span) => Span | null;
}

const CURL: OptionRule = {
  option: /^(?:-[sSkLvifgGnNIjO#]*[uU]|--(?:proxy-)?user(?:=|$))/,
  password: (text, [start, end]) => {
    const colon = text.slice(start, end).indexOf(":");
    return colon < 0 ? null : [start + colon + 1, end];
  },
};
const REDIS: OptionRule = { option: /^(?:-a|--pass)$/, password: (_text, value) => value };

function options(text: string, at: number, rule: OptionRule): Found {
  const spans: Span[] = [];
  let end = at;
  let takes = false;
  const add = (value: Span): void => {
    const span = rule.password(text, value);
    if (span && span[1] > span[0]) spans.push(span);
  };
  for (const word of wordsAt(text, at)) {
    const value = text.slice(word.start, word.end);
    if (!takes && PROGRAM_WORD.test(value)) break; // the next command, read from its own name
    end = word.after;
    if (takes) {
      takes = false;
      if (!value.startsWith("-")) add([word.start, word.end]);
      continue;
    }
    const option = isQuoted(word) ? undefined : rule.option.exec(value)?.[0];
    if (option === undefined) continue;
    if (option === value && !value.endsWith("=")) takes = true;
    else add(insideQuotes(text, word.start + option.length, word.end));
  }
  return { spans, end };
}

/** `sqlplus <user>/<password>@<database>`; "/nolog" and "/ as sysdba" hold no password. */
function sqlplus(text: string, at: number): Found {
  let end = at;
  for (const word of wordsAt(text, at)) {
    const value = text.slice(word.start, word.end);
    if (!value.startsWith("-")) {
      const login = /^([^/\s@]+)\/(\S+)/.exec(value);
      const database = login ? login[2].lastIndexOf("@") : 0;
      if (!login || database === 0) break;
      const start = word.start + login[1].length + 1;
      const length = database > 0 ? database : login[2].length;
      return { spans: [[start, start + length]], end: word.after };
    }
    end = word.after;
  }
  return { spans: [], end };
}

function readCommand(text: string, at: number, m: RegExpExecArray): Found {
  switch (m[1]?.toLowerCase()) {
    case "sshpass":
      return sshpass(text, at);
    case "curl":
      return options(text, at, CURL);
    case "redis-cli":
      return options(text, at, REDIS);
    case "sqlplus":
      return sqlplus(text, at);
    default:
      return netUser(text, at, m.index, !m[1] || /\.exe/i.test(m[0]));
  }
}

/** Redact the password in each such command; the rest of the command stays. */
export function redactCommandPasswords(text: string, placeholder: string): string {
  if (!ANY_PROGRAM.test(text)) return text;
  const re = new RegExp(PROGRAM_RE.source, PROGRAM_RE.flags);
  const spans: Span[] = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const at = re.lastIndex;
    const found = readCommand(text, at, m);
    spans.push(...found.spans);
    re.lastIndex = Math.max(at, found.end);
  }
  return replaceSpans(text, spans, placeholder);
}
