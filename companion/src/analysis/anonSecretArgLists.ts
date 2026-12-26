// Passwords in a command stored as a list (#4261): a JSON or Python array, the repeated "key=value"
// pieces an importer writes for an array ("process.args=mysql - process.args=-p<password>"), or items
// joined by commas. The command passes know a password by the program and the blank in front of it, so
// the items are joined with blanks, read by the normal pass, and only what it redacts is replaced back
// in the text as written. The forms of a raw audit line, a YAML block and sysdig are in
// anonSecretArgForms.ts (#4278). Part of the one-way secret pass (anonSecrets.ts).
//
// Every finder goes forward only: case text is attacker-influenced.
//
// PURE — no I/O.

import { ARG_FORM_FINDERS, type ListFinder } from "./anonSecretArgForms.js";
import { locateSecrets } from "./anonSecretLocate.js";
import { replaceSpans } from "./anonSecretWords.js";
import type { Span } from "./anonSecretValues.js";

// Only a text that names a program or a long option one of those passes knows is read.
const ANY_COMMAND =
  /mysql|maria|sqlcmd|osql|bcp|mongo|\bnet1?\b|psexec|paexec|sshpass|curl|redis-cli|sqlplus|schtasks|plink|putty|pscp|psftp|rar\b|7z|zip\b|passwd|nmcli|--[\w-]{0,30}(?:pass|secret|token|key)/i;

// An item in quotes, also in the escaped quotes of a JSON string (\"item\").
const QUOTED = /(\\{0,8})(["'])((?:(?!\1\2)(?:[^\\\n]|\\[^\n])){0,2000})\1\2/y;
const QUOTE = /\\{0,8}["']/g;
const COMMA = /\s*,\s*/y;
// "command": [...], "args": [...] and docker's "Path": "x", "Args": [...] are one command.
const COMMAND_HEAD =
  /(?:(?:command|entrypoint)\\{0,8}["']\s{0,4}:\s{0,4}\[\s*|Path\\{0,8}["']\s{0,4}:\s{0,4})$/i;
const ARGS_JOINT = /\s*(?:\]\s*)?,\s*\\{0,8}["']args\\{0,8}["']\s{0,4}:\s{0,4}\[\s*/iy;

/** The quoted items from `from`, separated by commas. */
function quotedRun(text: string, from: number): { run: Span[]; end: number } {
  const item = new RegExp(QUOTED.source, "y");
  const comma = new RegExp(COMMA.source, "y");
  const joint = new RegExp(ARGS_JOINT.source, ARGS_JOINT.flags);
  const command = COMMAND_HEAD.test(text.slice(Math.max(0, from - 40), from));
  const run: Span[] = [];
  let at = from;
  let end = from;
  for (;;) {
    item.lastIndex = at;
    const m = item.exec(text);
    if (!m) break;
    const open = m[1].length + m[2].length;
    run.push([at + open, item.lastIndex - open]);
    end = item.lastIndex;
    joint.lastIndex = end;
    comma.lastIndex = end;
    if (command && joint.test(text)) at = joint.lastIndex;
    else if (comma.test(text)) at = comma.lastIndex;
    else break;
  }
  return { run, end };
}

const quotedLists: ListFinder = (text) => {
  const lists: Span[][] = [];
  const quote = new RegExp(QUOTE.source, "g");
  for (let m = quote.exec(text); m; m = quote.exec(text)) {
    const { run, end } = quotedRun(text, m.index);
    if (run.length < 2) continue;
    lists.push(run);
    quote.lastIndex = end;
  }
  return lists;
};

// Where a "key=value" piece of a row ends: before the next piece, the host, a cut mark or the line end.
const PIECE_END = / - (?=[\w.]{1,80}=|@ )| @ |\n|…/g;
const LIST_KEY = /^([\w.]{0,80}?)(?:command|args|argv|cmd)=/i;
const ANY_KEY = /(?<![\w.])[\w.]{1,90}=/g;

/** The first list key in the piece [start, end): its name without the last part, and where the value starts. */
function firstListKey(text: string, start: number, end: number): { stem: string; value: number } | null {
  const piece = text.slice(start, end);
  for (const m of piece.matchAll(ANY_KEY)) {
    const key = LIST_KEY.exec(m[0]);
    if (key) return { stem: key[1].toLowerCase(), value: start + m.index + m[0].length };
  }
  return null;
}

/** "k.command=mysql - k.command=-uroot - k.args=-p<password>": the same key again is the next item. */
const repeatedKeys: ListFinder = (text) => {
  const lists: Span[][] = [];
  if (!text.includes(" - ")) return lists;
  let run: Span[] = [];
  let stem = "";
  const close = (): void => {
    if (run.length > 1) lists.push(run);
    run = [];
  };
  let start = 0;
  let afterDash = false;
  const piece = (end: number): void => {
    const key = afterDash ? LIST_KEY.exec(text.slice(start, Math.min(end, start + 90))) : null;
    if (key && run.length && key[1].toLowerCase() === stem) {
      run.push([start + key[0].length, end]);
      return;
    }
    close();
    const first = firstListKey(text, start, end);
    if (!first) return;
    stem = first.stem;
    run.push([first.value, end]);
  };
  for (const m of text.matchAll(PIECE_END)) {
    piece(m.index);
    start = m.index + m[0].length;
    afterDash = m[0] === " - ";
  }
  piece(text.length);
  close();
  return lists;
};

// An item, the comma between two items, or anything else.
const COMMA_TOKEN = /(?<item>[^\s,"'[\]]+)|(?<comma>, ?)|[\s\S]/g;

/** "mysql,-uroot,-p<password>". Only a list with an option in it: other comma lists are names. */
const commaLists: ListFinder = (text) => {
  const lists: Span[][] = [];
  let run: Span[] = [];
  let joined = false;
  const close = (): void => {
    if (run.length > 1 && run.some(([s]) => text[s] === "-" || text[s] === "/")) lists.push(run);
    run = [];
  };
  for (const m of text.matchAll(COMMA_TOKEN)) {
    if (m.groups?.item) {
      if (!joined) close();
      run.push([m.index, m.index + m[0].length]);
      joined = false;
    } else if (m.groups?.comma && run.length && !joined) {
      joined = true;
    } else {
      close();
      joined = false;
    }
  }
  close();
  return lists;
};

const FINDERS: readonly ListFinder[] = [quotedLists, repeatedKeys, commaLists, ...ARG_FORM_FINDERS];

// An item with a blank or a shell sign is one argument, so it goes in quotes.
const NEEDS_QUOTES = /[\s;|&<>]/;

/** The items as one command line, and where each item starts in it. */
function commandLine(text: string, run: readonly Span[]): { line: string; at: number[] } {
  let line = "";
  const at: number[] = [];
  for (const [start, end] of run) {
    const item = text.slice(start, end);
    const quoted = NEEDS_QUOTES.test(item);
    if (line) line += " ";
    if (quoted) line += '"';
    at.push(line.length);
    // Same length, so places in the line are places in the item.
    line += quoted ? `${item.replace(/"/g, "'").replace(/\n/g, " ")}"` : item;
  }
  return { line, at };
}

/** The places in `text` that `redact` hides when the items are one command line. */
function hiddenInList(
  text: string,
  run: readonly Span[],
  redact: (plain: string) => string,
  placeholder: string,
): Span[] {
  const { line, at } = commandLine(text, run);
  const redacted = redact(line);
  if (redacted === line) return [];
  const secrets = locateSecrets(line, redacted, placeholder);
  if (!secrets) return run.filter(([start]) => text[start] !== "-");
  const spans: Span[] = [];
  let first = 0;
  for (const { loose } of secrets) {
    const endOf = (i: number): number => at[i] + run[i][1] - run[i][0];
    while (first < run.length && endOf(first) <= loose.start) first += 1;
    for (let i = first; i < run.length && at[i] < loose.end; i += 1) {
      const from = Math.max(loose.start, at[i]);
      const to = Math.min(loose.end, endOf(i));
      if (to > from) spans.push([run[i][0] + from - at[i], run[i][0] + to - at[i]]);
    }
  }
  return spans;
}

/** Redact, in each list, what `redact` finds in the list as a command line. */
export function redactListedSecrets(
  text: string,
  redact: (plain: string) => string,
  placeholder: string,
): string {
  if (!ANY_COMMAND.test(text)) return text;
  let out = text;
  for (const find of FINDERS) {
    // In text order: a YAML list with "args" above "command" is read the other way round.
    const spans = find(out)
      .flatMap((run) => hiddenInList(out, run, redact, placeholder))
      .sort((a, b) => a[0] - b[0]);
    out = replaceSpans(out, spans, placeholder);
  }
  return out;
}
