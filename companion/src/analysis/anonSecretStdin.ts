// A password given to passwd/chpasswd, to "sudo -S" or to su on standard input: piped in by echo/printf, or
// as a here-string (#4265, #4271, #4286); a here-document for chpasswd is in anonSecretHeredoc.ts. The word that marks it can stand BEHIND it, so no masker can know the piece a
// length limit leaves: the importers use keepBeforeFed/cutFed and end such a row before the password.
// Part of the one-way secret pass (anonSecrets.ts, through anonSecretToolOptions.ts).
//
// PURE — no I/O. Every pattern is bounded: case text is attacker-influenced.

import { redactHeredocPasswords } from "./anonSecretHeredoc.js";
import type { Span } from "./anonSecretValues.js";
import { insideQuotes, replaceSpans, wordsAt } from "./anonSecretWords.js";

interface Fed {
  start: number;
  end: number;
  marked: number; // where the name that marks the value ends
}

/** `echo ` or `printf ` with its switches, as a lookbehind. */
const ECHO = String.raw`(?<![\w.-])(?:echo|printf)(?:[ \t]{1,4}-[neE]{1,3}){0,2}[ \t]{1,4}`;

// echo <user>:<password> | chpasswd, echo <password> | passwd --stdin <user>.
const PIPED = new RegExp(
  String.raw`(?<=${ECHO})(?![ \t-])[^|\n]{1,256}?(?=[ \t]{0,4}\|[ \t]{0,4}(?:sudo[ \t]{1,4})?(?:\/usr)?(?:\/s?bin\/)?(ch)?passwd(?![\w./-]))`,
  "g",
);

// echo <password> | sudo -S <command>. The value holds no shell sign outside quotes, so an earlier command
// of the line is never part of it.
const ECHOED = new RegExp(
  String.raw`(?<=${ECHO})(?![ \t-])(?:"[^"\n]{0,256}"|'[^'\n]{0,256}'|\\.|[^|;&<>"'\\\n]){1,256}?(?=[ \t]{0,4}\|[ \t]{0,4}(?:\/usr)?(?:\/s?bin\/)?sudo(?![\w.-]))`,
  "g",
);

// echo <password> | su. "sudo su" is not here: without -S, sudo reads the terminal and the line is a command.
const TO_SU = /\|[ \t]{0,4}(?:\/usr)?(?:\/bin\/)?su(?![\w./-])/g;
// The one word that echo, or printf behind its "%s", writes. It ends the text in front of the pipe.
const SU_WORD = new RegExp(
  String.raw`(?<=${ECHO}(?:(?:\\?["'])?%s(?:\\{1,2}n)?(?:\\?["'])?[ \t]{1,4})?)(?![ \t-])(?:\\?"[^"\s]{1,128}?\\?"|\\?'[^'\s]{1,128}?\\?'|[^\s|;&<>"']{1,128})(?=[ \t]{0,4}$)`,
);
// su and its own words, in front of a here-string.
const SU_HERE =
  /(?<![\w.-]|grep[ \t])su(?![\w./-])(?:[ \t]{1,4}(?:-{1,2}[\w-]{0,20}|[a-z_][\w-]{0,31}|\\?"[^"\n]{0,60}"|\\?'[^'\n]{0,60}')){0,6}[ \t]{0,4}$/;
// What a root shell is told through su, never a password.
const SHELL_WORD = /^(?:id|whoami|exit)(?:\\n)?$/;

const HERE = /<<<[ \t]{0,4}/g;
// passwd reads standard input only with --stdin.
const TOOL = /(?<![\w.-]|etc\/)(?:(chpasswd)|passwd(?=[^\n|;&<]{0,80}--stdin))(?![\w./-])[^\n|;&<]{0,80}$/;
const SUDO = /(?<![\w.-])sudo(?![\w.-])/g;
const TAKES_VALUE = /^(?:-[pugCTUrthRDc]|--(?:user|group|prompt))$/;
// echo <password> | docker login --password-stdin (also podman, helm registry login, crane and the like).
const TO_LOGIN = new RegExp(
  String.raw`(?<=${ECHO})(?![ \t-])(?:"[^"\n]{0,256}"|'[^'\n]{0,256}'|\\.|[^|;&<>"'\\\n]){1,256}?(?=[ \t]{0,4}\|[^|;&\n]{0,200}?--password-stdin(?![\w-]))`,
  "g",
);
const STDIN_LOGIN = /(?<![\w-])--password-stdin(?![\w-])[^\n|;&<]{0,80}$/;

// What "apt-get" and the like are told, never a password.
const ANSWER = /^(?:y|yes|n|no)(?:\\n)?$/i;

/** Where the option that makes this sudo read standard input ends, or -1. */
function stdinOption(text: string, at: number): number {
  let skip = false;
  for (const word of wordsAt(text, at)) {
    const value = text.slice(word.start, word.end);
    if (skip) {
      skip = false;
      continue;
    }
    if (value === "--stdin" || /^-[A-Za-z]*S/.test(value)) return word.after;
    if (!value.startsWith("-")) return -1;
    skip = TAKES_VALUE.test(value);
  }
  return -1;
}

/** `echo <password> | sudo -S`. */
function echoedToSudo(text: string): Fed[] {
  const out: Fed[] = [];
  for (const m of text.matchAll(ECHOED)) {
    const after = m.index + m[0].length;
    const sudo = new RegExp(SUDO.source, SUDO.flags);
    sudo.lastIndex = after;
    if (!sudo.test(text)) continue;
    const marked = stdinOption(text, sudo.lastIndex);
    if (marked < 0) continue;
    const [start, end] = insideQuotes(text, m.index, after);
    const value = text.slice(start, end);
    if (!value.startsWith("$") && !ANSWER.test(value)) out.push({ start, end, marked });
  }
  return out;
}

/** `echo <password> | <tool> login --password-stdin`. */
function echoedToLogin(text: string): Fed[] {
  const out: Fed[] = [];
  for (const m of text.matchAll(TO_LOGIN)) {
    const after = m.index + m[0].length;
    const [start, end] = insideQuotes(text, m.index, after);
    if (text[start] !== "$") out.push({ start, end, marked: text.indexOf("--password-stdin", after) + 16 });
  }
  return out;
}

/** True when the sudo command that ends `before` reads standard input. */
function sudoReads(before: string): boolean {
  const last = [...before.matchAll(SUDO)].at(-1);
  return !!last && !/[|;&\n]/.test(before.slice(last.index)) && stdinOption(before, last.index + 4) >= 0;
}

const isSuPassword = (value: string): boolean =>
  !/\s/.test(value) && !value.startsWith("$") && !ANSWER.test(value) && !SHELL_WORD.test(value);

/** `echo <password> | su`. */
function echoedToSu(text: string): Fed[] {
  const out: Fed[] = [];
  for (const m of text.matchAll(TO_SU)) {
    const before = text.slice(Math.max(0, m.index - 200), m.index);
    const word = SU_WORD.exec(before);
    if (!word) continue;
    const from = m.index - before.length + word.index;
    const [start, end] = insideQuotes(text, from, from + word[0].length);
    if (isSuPassword(text.slice(start, end))) out.push({ start, end, marked: m.index + m[0].length + 1 });
  }
  return out;
}

/** True when the command that ends `before` is su, and no sudo stands in front of it. */
function suReads(before: string): boolean {
  const su = SU_HERE.exec(before);
  if (!su) return false;
  const last = [...before.slice(0, su.index).matchAll(SUDO)].at(-1);
  return !last || /[|;&\n]/.test(before.slice(last.index, su.index));
}

/** `chpasswd <<< <user>:<password>`, `sudo -S cmd <<< <password>`, `su <user> <<< <password>`. */
function hereStrings(text: string): Fed[] {
  const out: Fed[] = [];
  for (const m of text.matchAll(HERE)) {
    const before = text.slice(Math.max(0, m.index - 160), m.index);
    const tool = TOOL.exec(before);
    const su = !tool && suReads(before);
    if (!tool && !su && !sudoReads(before) && !STDIN_LOGIN.test(before)) continue;
    let start = m.index + m[0].length;
    const quote = /^\\?["']/.exec(text.slice(start, start + 2))?.[0] ?? "";
    start += quote.length;
    const rest = text.slice(start, start + 257);
    let stop = quote ? rest.indexOf(quote) : rest.search(/[\s|;&<>"'…]/);
    // A row cut inside the quotes has no closing one.
    if (su && stop < 0) stop = rest.search(/[\s…]/);
    const end = start + (stop < 0 ? Math.min(rest.length, 256) : stop);
    if (tool?.[1]) {
      const colon = text.slice(start, end).indexOf(":");
      if (colon < 0) continue;
      start += colon + 1;
    }
    if (su && !isSuPassword(text.slice(start, end))) continue;
    if (end > start && text[start] !== "$") out.push({ start, end, marked: m.index });
  }
  return out;
}

/** The passwords whose mark is not the passwd/chpasswd that the pipe leads to. */
function fedPasswords(text: string): Fed[] {
  const echoed = text.includes("sudo") ? echoedToSudo(text) : [];
  const here = text.includes("<<<") ? hereStrings(text) : [];
  const toSu = text.includes("su") ? echoedToSu(text) : [];
  const login = text.includes("--password-stdin") ? echoedToLogin(text) : [];
  return [...echoed, ...toSu, ...here, ...login];
}

/** The passwords piped into passwd/chpasswd. */
function pipedPasswords(text: string): Fed[] {
  if (!text.includes("passwd")) return [];
  return Array.from(text.matchAll(PIPED)).flatMap((m): Fed[] => {
    const [first, end] = insideQuotes(text, m.index, m.index + m[0].length);
    let start = first;
    const value = text.slice(start, end);
    if (m[1]) {
      const colon = value.indexOf(":");
      if (colon < 0) return [];
      start += colon + 1;
    } else if (value.startsWith("$")) return []; // a variable is no password
    const name = text.indexOf("passwd", m.index + m[0].length);
    return [{ start, end, marked: name + "passwd".length + 1 }];
  });
}

// A stored chpasswd pipe whose tool name the length limit cut, fully or in part.
const CUT_PIPE = new RegExp(
  String.raw`(?<=${ECHO}["']?[\w.-]{1,32}:)(?![$/ ])[^|\n"' ]{1,256}(?=["']?[ \t]{0,4}\|[ \t]{0,4}(?:sudo[ \t]{1,4})?(?:c(?:h(?:p(?:a(?:s(?:s(?:w)?)?)?)?)?)?)?(?=$| ?…|#[0-9a-f]{16}| -? ?@ ))`,
  "g",
);

export function redactCutPipe(text: string, placeholder: string): string {
  if (!text.includes("echo") && !text.includes("printf")) return text;
  return text.replace(CUT_PIPE, placeholder);
}

/** Redact each password fed on standard input; the rest of the command stays. */
export function redactFedPasswords(text: string, placeholder: string): string {
  let out = text;
  for (const read of [pipedPasswords, fedPasswords]) {
    const spans = read(out)
      .sort((a, b) => a.start - b.start)
      .map((f): Span => [f.start, f.end]);
    out = replaceSpans(out, spans, placeholder);
  }
  return redactCutPipe(redactHeredocPasswords(out, placeholder), placeholder);
}

/** How much of `text` a cut at `keep` can show: it stops before a password whose mark would be cut. */
export function keepBeforeFed(text: string, keep: number): number {
  if (text.length <= keep || !/passwd|sudo|--password-stdin|(?<![\w.-])su(?![\w.-])/.test(text)) return keep;
  const cut = [...pipedPasswords(text), ...fedPasswords(text)].filter(
    (f) => f.start < keep && f.marked > keep,
  );
  return cut.reduce((least, f) => Math.min(least, f.start), keep);
}

/** `text.slice(0, max)` that never keeps a password without its mark. */
export const cutFed = (text: string, max: number): string => text.slice(0, keepBeforeFed(text, max));
