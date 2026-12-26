// The lines of a here-document for chpasswd (#4286): `chpasswd <<EOF`, then `user:password`, then `EOF`.
// The mark stands BEFORE the passwords, so a length limit needs no rule of its own. A shell history holds
// one line per row, so its import labels each such line (heredocInput) and the masker reads the label.
// Part of the one-way secret pass, through anonSecretStdin.ts.
//
// PURE — no I/O. Every pattern is bounded, and each character is read once: case text is attacker-influenced.

import type { Span } from "./anonSecretValues.js";
import { replaceSpans } from "./anonSecretWords.js";

/** `EOF`, `'EOF'`, `"EOF"`, `\"EOF\"` or `\EOF` behind `<<` or `<<-`. */
const HERE_MARK = String.raw`<<(?!<)-?[ \t]{0,4}(?:\\{0,2}["'](?<quoted>[A-Za-z_][\w-]{0,32})\\{0,2}["']|\\?(?<bare>[A-Za-z_][\w-]{0,32}))`;
const TOOL = String.raw`(?:\/usr)?(?:\/s?bin\/)?chpasswd(?![\w./-])`;

// chpasswd takes options and no file name, so "grep chpasswd notes <<EOF" is not one.
const OPTIONS = String.raw`(?:[ \t]{1,4}(?:-{1,2}[\w=-]{1,20}(?:[ \t]{1,4}[A-Z/][\w./]{0,40})?|\d?>{1,2}[ \t]{0,2}[\w./&-]{1,40})){0,6}[ \t]{0,4}`;

// chpasswd <<EOF, and cat <<EOF | chpasswd.
const OPENERS: readonly string[] = [
  String.raw`(?<![\w.-]|etc\/)chpasswd(?![\w./-])${OPTIONS}${HERE_MARK}`,
  String.raw`${HERE_MARK}[ \t]{0,4}\|[ \t]{0,4}(?:sudo[ \t]{1,4}(?:-[A-Za-z]{1,4}[ \t]{1,4})?)?${TOOL}(?:[ \t]{1,4}-[\w=-]{1,20}){0,4}`,
];

const NAME = String.raw`[A-Za-z_][\w.$-]{0,31}:`;
const ENTRY = new RegExp(String.raw`^(?:[ \t]|\\t){0,8}${NAME}`);
// A line break as written, or as JSON and the importers write it.
const BREAK = String.raw`\r?\n|(?:\\{1,2}r)?\\{1,2}n`;
const LINES_FOLLOW = new RegExp(String.raw`^[ \t]{0,4}(?:[;&|>][^\n\\]{0,80})?(?:${BREAK})`);
// What a stored row, a shortened text or a JSON string puts behind the text of a command.
const ROW_END = /…|#[0-9a-f]{16}| (?:- )?@ |\\?"(?=[,}\]]|$)|\\$/;

interface Opener {
  index: number;
  end: number;
  mark: string;
}

function openers(text: string): Opener[] {
  const found = OPENERS.flatMap((source) => Array.from(text.matchAll(new RegExp(source, "g"))));
  return found
    .map((m) => ({
      index: m.index,
      end: m.index + m[0].length,
      mark: m.groups?.quoted ?? m.groups?.bare ?? "",
    }))
    .sort((a, b) => a.index - b.index);
}

const isMark = (line: string, mark: string): boolean =>
  line.startsWith(mark) && !/[\w.:-]/.test(line.charAt(mark.length));

/** The password of one entry: [start, end) of `text`, ended before what a row adds. */
function password(text: string, start: number, end: number): Span {
  const value = text.slice(start, end);
  const stop = ROW_END.exec(value)?.index ?? value.length;
  const kept = value.slice(0, stop).trimEnd();
  // A variable is no password.
  return /^\$\{?[A-Za-z_]\w{0,64}\}?$/.test(kept) ? [start, start] : [start, start + kept.length];
}

/** A body with its line breaks: each entry holds the rest of its line. Returns where the body ends. */
function readLines(text: string, from: number, mark: string, out: Span[]): number {
  const breaks = new RegExp(BREAK, "g");
  breaks.lastIndex = from;
  let at = from;
  for (;;) {
    const next = breaks.exec(text);
    const end = next ? next.index : text.length;
    const line = text.slice(at, end);
    if (isMark(line.replace(/^(?:[ \t]|\\t)+/, ""), mark)) return end;
    const entry = ENTRY.exec(line);
    if (entry) out.push(password(text, at + entry[0].length, end));
    else if (line.trim()) return at;
    if (!next) return text.length;
    at = breaks.lastIndex;
  }
}

/** A body in one line: a password runs up to the next `user:`, or up to the mark. */
function readJoined(text: string, from: number, mark: string, out: Span[]): number {
  const words = /\S+/g;
  words.lastIndex = from;
  let open: Span | null = null;
  let at = from;
  for (let word = words.exec(text); word; word = words.exec(text)) {
    const value = word[0];
    const entry = ENTRY.exec(value);
    if (isMark(value, mark) || (!entry && (!open || /^(?:…|@|-)$/.test(value)))) break;
    if (entry && open) out.push(password(text, open[0], open[1]));
    open = [entry ? word.index + entry[0].length : open![0], words.lastIndex];
    at = words.lastIndex;
    if (ROW_END.test(value)) break;
  }
  if (open) out.push(password(text, open[0], open[1]));
  return at;
}

/** The passwords of every here-document for chpasswd in `text`. */
function documentPasswords(text: string): Span[] {
  const out: Span[] = [];
  let done = 0;
  for (const opener of openers(text)) {
    if (opener.index < done) continue;
    const rest = text.slice(opener.end, opener.end + 100);
    const lines = LINES_FOLLOW.exec(rest);
    done = lines
      ? readLines(text, opener.end + lines[0].length, opener.mark, out)
      : readJoined(text, opener.end, opener.mark, out);
  }
  return out;
}

const LABEL = "[input of chpasswd <<";
const LABELLED = new RegExp(String.raw`\[input of chpasswd <<[\w-]{1,33}\][ \t]{1,4}${NAME}`, "g");

/**
 * The passwords of the labelled rows of a shell history. A stored command line holds the whole line, so a
 * password has no length bound here: it ends at its line, or at the next label on the same line. Each
 * search stops at the next label, so the text is read once.
 */
function labelledPasswords(text: string): Span[] {
  const stop = new RegExp(String.raw`${BREAK}|\[input of chpasswd <<`, "g");
  return Array.from(text.matchAll(LABELLED), (m): Span => {
    const start = m.index + m[0].length;
    stop.lastIndex = start;
    return password(text, start, stop.exec(text)?.index ?? text.length);
  });
}

/** Redact the passwords a here-document gives to chpasswd. */
export function redactHeredocPasswords(text: string, placeholder: string): string {
  if (!text.includes("chpasswd") || !text.includes("<<")) return text;
  let out = text.includes(LABEL) ? replaceSpans(text, labelledPasswords(text), placeholder) : text;
  out = replaceSpans(out, documentPasswords(out), placeholder);
  return out;
}

// A history file that never writes the closing mark is not followed further than this.
const MAX_INPUT_LINES = 100;

/** The mark of the here-document a history line leaves open, or "". */
function leftOpen(line: string): string {
  const opener = line.includes("chpasswd") ? openers(line)[0] : undefined;
  return opener && /^[ \t]*(?:[;&|>].*)?$/.test(line.slice(opener.end)) ? opener.mark : "";
}

/**
 * Reads one shell history line by line, in file order. For each line it gives the label of a line that
 * a here-document gives to chpasswd, or "". The line itself is stored as it is written.
 */
export function heredocFollower(): (command: string) => string {
  let mark = "";
  let lines = 0;
  return (command) => {
    // zsh ends each continued line in "\".
    const line = command.replace(/\\$/, "").trim();
    if (mark && !isMark(line, mark) && ENTRY.test(line) && lines < MAX_INPUT_LINES) {
      lines += 1;
      return `${LABEL}${mark}] `;
    }
    mark = leftOpen(line);
    lines = 0;
    return "";
  };
}

/** The label of each line of a whole history (heredocFollower). */
export function heredocInput(commands: readonly string[]): string[] {
  return commands.map(heredocFollower());
}
