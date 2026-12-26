// Passwords that remote-access, scheduled-task and archive tools take (#4265): net use <share> <password>,
// psexec -p, schtasks /p and /rp, plink -pw, rar -hp<password>, 7z -p<password>, echo <password> | passwd.
// Part of the one-way secret pass (anonSecrets.ts). There is one pass per tool, so a command inside a quoted
// argument of another one (schtasks /tr "net use ...") is still read. Each pass goes forward only: case text
// is attacker-influenced.
//
// PURE — no I/O.

import { COMMAND_START, ROW_END, type Found } from "./anonSecretCommands.js";
import { readQuoted, type Span } from "./anonSecretValues.js";
import { insideQuotes, isQuoted, replaceSpans, wordsAt, type Word } from "./anonSecretWords.js";

interface Tool {
  /** A quick test that the text can name the tool. */
  hint: RegExp;
  names: string;
  /** Reads the command behind the program name `written`, which stands at `nameAt`. */
  read: (text: string, at: number, nameAt: number, written: string) => Found;
}

const valueOf = (text: string, word: Word): string => text.slice(word.start, word.end);

/** `spaced`: the password is the next word. `glued`: it is written directly behind the option. */
function options(rule: { spaced?: RegExp; glued?: RegExp }): Tool["read"] {
  return (text, at) => {
    const spans: Span[] = [];
    let end = at;
    let takes = false;
    for (const word of wordsAt(text, at)) {
      const value = valueOf(text, word);
      end = word.after;
      if (takes) {
        takes = false;
        if (!/^(?:[-/]|\*$)/.test(value)) spans.push([word.start, word.end]); // "*" asks for the password
        continue;
      }
      const glued = rule.glued?.exec(value)?.[0];
      if (glued) spans.push(insideQuotes(text, word.start + glued.length, word.end));
      else takes = !isQuoted(word) && !!rule.spaced?.test(value);
    }
    return { spans, end };
  };
}

/** `psexec \\host -u <user> -p <password> <command>`: the options of the remote command are not its own. */
const psexec: Tool["read"] = (text, at) => {
  let next: "password" | "other" | "session" | null = null; // what the option before this word takes
  let end = at;
  for (const word of wordsAt(text, at)) {
    const value = valueOf(text, word);
    if (next === "password" && !/^[-/]/.test(value)) {
      return { spans: [[word.start, word.end]], end: word.after };
    }
    const taken = next === "other" || (next === "session" && /^\d+$/.test(value));
    if (!taken && !/^(?:[-/@]|\\\\)/.test(value)) break; // the remote command
    end = word.after;
    if (next === "other") next = null;
    else if (/^[-/]p$/i.test(value)) next = "password";
    else if (/^[-/][unrwag]$/i.test(value)) next = "other";
    else next = /^[-/]i$/i.test(value) ? "session" : null;
  }
  return { spans: [], end };
};

interface NetUse {
  more: Word[]; // the words behind the share that are no switch
  user: boolean; // /user:<name> stands with them
  late: boolean; // a switch stands behind the first one
  end: number;
}

/** The words of the `net use` at `at`, or null when it is another `net` command or takes no password. */
function readNetUse(text: string, at: number): NetUse | null {
  const read: NetUse = { more: [], user: false, late: false, end: at };
  let isUse = false;
  let share = false;
  for (const word of wordsAt(text, at)) {
    const value = valueOf(text, word);
    if (!isUse) {
      if (!/^use$/i.test(value)) return null;
      isUse = true;
    } else if (!isQuoted(word) && ROW_END.test(value)) {
      break;
    } else if (/^\/[a-z]/i.test(value)) {
      if (/^\/d/i.test(value)) return null; // /delete
      read.user ||= /^\/u(?:ser)?:/i.test(value);
      read.late ||= read.more.length > 0;
    } else if (share) {
      read.more.push(word);
    } else {
      share = /^(?:\\\\|https?:)/i.test(value);
    }
    read.end = word.after;
    if (read.more.length > 1) break;
  }
  return read;
}

/** `net use [Z:] <share> [<password>] [/user:<name>]`, in any order. */
const netUse: Tool["read"] = (text, at, nameAt, written) => {
  const read = readNetUse(text, at);
  if (!read) return { spans: [], end: at };
  const none = { spans: [], end: read.end };
  const word = read.more[0];
  const value = word ? valueOf(text, word) : "";
  if (!word || !/[A-Za-z0-9]/.test(value)) return none; // "*" asks for the password
  const isPlain = /^[a-z]+[.,:]?$/.test(value); // "net use \\srv01\c$ was blocked" is a sentence
  const isCommand = (): boolean =>
    /\.exe/i.test(written) || COMMAND_START.test(text.slice(Math.max(0, nameAt - 16), nameAt));
  const whole = read.more.length === 1;
  const isPassword =
    read.late || (whole && (read.user || !isPlain || isCommand())) || (read.user && !isPlain);
  return isPassword ? { spans: [[word.start, word.end]], end: read.end } : none;
};

const TOOLS: readonly Tool[] = [
  { hint: /net/i, names: "net1?", read: netUse },
  { hint: /p[as]exec/i, names: "psexec(?:64)?|paexec", read: psexec },
  { hint: /schtasks/i, names: "schtasks", read: options({ spaced: /^\/r?p$/i }) },
  { hint: /plink|putty|pscp|psftp/i, names: "plink|putty|pscp|psftp", read: options({ spaced: /^-pw$/i }) },
  // "-p-" tells unrar to ask for no password.
  { hint: /rar|7z/i, names: "(?:win|un)?rar|7z[arz]?", read: options({ glued: /^-(?:hp|p)(?!-?$)/i }) },
  { hint: /zip/i, names: "(?:un)?zip", read: options({ spaced: /^-P$/ }) },
];
// A name after a JSON-escaped line break (\nnet) is a word of its own.
const COMPILED = TOOLS.map((tool) => ({
  ...tool,
  re: new RegExp(`(?:(?<![\\w.-])|(?<=\\\\[nrt]))(?:${tool.names})(?:\\.exe)?(?:\\\\?["'])?(?=[ \\t])`, "gi"),
}));

// echo <user>:<password> | chpasswd, echo <password> | passwd --stdin <user>.
const PIPED =
  /(?<=(?<![\w.-])(?:echo|printf)(?:[ \t]{1,4}-[neE]{1,3}){0,2}[ \t]{1,4})(?![ \t-])[^|\n]{1,256}?(?=[ \t]{0,4}\|[ \t]{0,4}(?:sudo[ \t]{1,4})?(?:\/usr)?(?:\/s?bin\/)?(ch)?passwd(?![\w./-]))/g;

function redactPiped(text: string, placeholder: string): string {
  if (!text.includes("passwd")) return text;
  const spans = Array.from(text.matchAll(PIPED)).flatMap((m): Span[] => {
    const [start, end] = insideQuotes(text, m.index, m.index + m[0].length);
    const value = text.slice(start, end);
    if (!m[1]) return value.startsWith("$") ? [] : [[start, end]]; // a variable is no password
    const colon = value.indexOf(":");
    return colon < 0 ? [] : [[start + colon + 1, end]];
  });
  return replaceSpans(text, spans, placeholder);
}

/** Redact the password in each such command; the rest of the command stays. */
export function redactToolPasswords(text: string, placeholder: string): string {
  let out = redactPiped(text, placeholder);
  for (const tool of COMPILED) {
    if (!tool.hint.test(out)) continue;
    const re = new RegExp(tool.re.source, tool.re.flags);
    const spans: Span[] = [];
    for (let m = re.exec(out); m; m = re.exec(out)) {
      const at = re.lastIndex;
      const found = tool.read(out, at, m.index, m[0]);
      spans.push(...found.spans);
      re.lastIndex = Math.max(at, found.end);
    }
    out = replaceSpans(out, spans, placeholder);
  }
  return out;
}

const PW_VARIABLE = /(?<!\w)\$(?:\w{1,16}:)?pw[ \t]{0,8}=[ \t]{0,8}/gi;
const PATH_VALUE = /^(?:[a-z]:|\\\\|\.{0,2}[\\/]|hk(?:lm|cu|ey_))/i;
const JOINED = /[ \t]{0,8}\+[ \t]{0,8}(?=\\?["'])/y;

/**
 * `$pw = '<password>'`, also `'a' + 'b'`. "pw" is no secret key of its own: the key pass runs before the
 * registry pass, which reads the same variable, so this one runs after both.
 */
export function redactPwVariables(text: string, placeholder: string): string {
  const re = new RegExp(PW_VARIABLE.source, PW_VARIABLE.flags);
  const joined = new RegExp(JOINED.source, JOINED.flags);
  const spans: Span[] = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    let found = readQuoted(text, re.lastIndex);
    if (!found || PATH_VALUE.test(text.slice(found.span[0], found.span[1]))) continue;
    while (found) {
      spans.push(found.span);
      re.lastIndex = found.after;
      joined.lastIndex = found.after;
      found = joined.test(text) ? readQuoted(text, joined.lastIndex) : null;
    }
  }
  return replaceSpans(text, spans, placeholder);
}
