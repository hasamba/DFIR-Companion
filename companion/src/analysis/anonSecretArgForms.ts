// Three more ways a command is stored as a list of arguments (#4278): the fields of a raw Linux audit
// EXECVE line, a YAML block list and the dot-joined argument field of sysdig. Each finder gives the
// places of the items; anonSecretArgLists.ts reads them as one command line.
//
// Every finder goes forward only: case text is attacker-influenced.
//
// PURE — no I/O.

import type { Span } from "./anonSecretValues.js";

/** A list is its items, each as [start, end) of the text. */
export type ListFinder = (text: string) => Span[][];

// a0="x" a1="y", also in the escaped quotes of a JSON string. The kernel writes an argument with a
// blank or a quote as hex without quotes: it is one item too, and is not decoded.
const AUDIT_ARG = / ?a(\d{1,3})=(?:(\\{0,8}")((?:(?!\2)(?:[^\\\n]|\\[^\n])){0,2000})\2|([^\s"\\]{1,2000}))/y;
const AUDIT_HEAD = /(?<![\w.])a0=/g;

const auditArgs: ListFinder = (text) => {
  const lists: Span[][] = [];
  const head = new RegExp(AUDIT_HEAD.source, "g");
  const arg = new RegExp(AUDIT_ARG.source, "y");
  for (let start = head.exec(text); start; start = head.exec(text)) {
    arg.lastIndex = start.index;
    const run: Span[] = [];
    let end = head.lastIndex;
    for (let m = arg.exec(text); m && Number(m[1]) === run.length; m = arg.exec(text)) {
      end = arg.lastIndex;
      const to = end - (m[2]?.length ?? 0);
      run.push([to - (m[3] ?? m[4]).length, to]);
    }
    if (run.length > 1) lists.push(run);
    head.lastIndex = end;
  }
  return lists;
};

// Watson numbers the rows of a paste ("12: "). The indent counts from behind that number.
const ROW_NUMBER = /^\d{1,9}: ?/;
const YAML_KEY = /^( *(?:- +)?)(command|args|entrypoint):[ \t]*(?:#.*)?\r?$/;
const YAML_ITEM = /^([ \t]*)- +/;
const YAML_SKIP = /^[ \t]*(?:#.*)?\r?$/;
// The order the program reads them in. A dump with sorted keys writes "args" above "command".
const YAML_ORDER = ["entrypoint", "command", "args"] as const;

interface YamlGroup {
  column: number;
  indent: number | null;
  key: string;
  items: Map<string, Span[]>;
}

/** The place of the value of the item line: without its quotes and a comment behind it. */
function yamlValue(line: string, from: number): Span {
  const end = line.trimEnd().length;
  const quote = line[from];
  if (quote === '"' || quote === "'") {
    const close = line.indexOf(quote, from + 1);
    const rest = close < 0 ? "" : line.slice(close + 1, end).trimStart();
    if (close >= 0 && (!rest || rest.startsWith("#"))) return [from + 1, close];
    return [from, end];
  }
  const comment = line.indexOf(" #", from);
  return [from, Math.max(from, comment < 0 ? end : comment)];
}

/** The `command:` / `args:` / `entrypoint:` lists of one object are one command. */
const yamlBlocks: ListFinder = (text) => {
  const lists: Span[][] = [];
  let group: YamlGroup | null = null;
  const close = (): void => {
    const run = group ? YAML_ORDER.flatMap((key) => group?.items.get(key) ?? []) : [];
    if (run.length > 1) lists.push(run);
    group = null;
  };
  let at = 0;
  for (const line of text.split("\n")) {
    const skip = ROW_NUMBER.exec(line)?.[0].length ?? 0;
    const row = line.slice(skip);
    const key = YAML_KEY.exec(row);
    const item = key ? null : YAML_ITEM.exec(row);
    if (key) {
      const column = key[1].length;
      if (!group || group.column !== column || group.items.has(key[2]) || key[1].includes("-")) {
        close();
        group = { column, indent: null, key: key[2], items: new Map() };
      }
      group.key = key[2];
      group.indent = null;
      group.items.set(key[2], []);
    } else if (
      group &&
      item &&
      item[1].length >= group.column &&
      item[1].length === (group.indent ?? item[1].length)
    ) {
      group.indent = item[1].length;
      const [from, to] = yamlValue(row, item[0].length);
      group.items.get(group.key)?.push([at + skip + from, at + skip + to]);
    } else if (!YAML_SKIP.test(row)) close();
    at += line.length + 1;
  }
  close();
  return lists;
};

// sysdig prints the arguments behind the program joined with dots: "exe=x args=-uroot.-p<pw>.shop. tid=".
// The last dot can be missing where the line was shortened.
const SYSDIG =
  /(?<![\w.])exe=([^\s]{1,300}) args=([^\n]{1,2000}?)(?:\.(?=\r?$| [a-z_]{1,20}=| @ | - |"| ?…)|(?=\r?$| ?…))/gm;
// A dot parts two arguments where an option, a path, an address or ssh follows.
const SYSDIG_PART = /\.(?=-[-A-Za-z]|\/|[a-z][a-z0-9+]{1,10}:\/\/|(?:ssh|scp|sftp)(?:\.|$))/;
// An option with its value as the next argument. That value ends at the next dot.
const SYSDIG_OPTION = /^(-[A-Za-z]|--[\w-]{1,40})\.([^.]*)/;

/** The arguments in one part, which starts at `at` of the text. */
function sysdigItems(part: string, at: number): Span[] {
  const option = SYSDIG_OPTION.exec(part);
  if (!option) return [[at, at + part.length]];
  const value = at + option[1].length + 1;
  const items: Span[] = [
    [at, at + option[1].length],
    [value, value + option[2].length],
  ];
  if (part.length > option[0].length) items.push([at + option[0].length + 1, at + part.length]);
  return items;
}

const sysdigArgs: ListFinder = (text) => {
  const lists: Span[][] = [];
  for (const m of text.matchAll(SYSDIG)) {
    const exe = m.index + "exe=".length;
    const run: Span[] = [[exe, exe + m[1].length]];
    let at = exe + m[1].length + " args=".length;
    for (const part of m[2].split(SYSDIG_PART)) {
      run.push(...sysdigItems(part, at));
      at += part.length + 1;
    }
    lists.push(run);
  }
  return lists;
};

export const ARG_FORM_FINDERS: readonly ListFinder[] = [auditArgs, yamlBlocks, sysdigArgs];
