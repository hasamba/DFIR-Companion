// The command line as its own structured tag on a synthesis row (#1951).
//
// Every model-facing row goes through promptDescription(): 240 characters, head + " … " + tail.
// A Chainsaw Sysmon EID 1 row is often ~480 characters — rule name, Image=, CommandLine=,
// ParentImage=, ParentCommandLine=, host — and the cut lands inside CommandLine=. On INC-2026-027
// the model read `… powershell.exe - CommandLi … @ host` and wrote that the command line was
// truncated, although the full value sat in the row's `commandLine` field.
//
// So the stored `commandLine` gets its own seat: `<cmd:…>`, capped at CMD_TAG_MAX with head and
// tail kept. It is emitted ONLY when the description render does not already show the arguments,
// so a short row costs zero extra tokens and renders as before. The leading image path is dropped
// when it repeats the row's image — `<proc:…>` already names it.
//
// A value that is cut is masked first (#4153): see maskThenClip. Dropping the image is a cut too, also in
// a short command: see argsKeepingMasks.
//
// PURE — no I/O. Not a prompt constant: the eval change gate hashes only prompts/*.ts.

import type { ForensicEvent } from "./stateTypes.js";
import { maskForCut } from "./cutMasked.js";
import { plainHeadAndTail, plainPromptDescription } from "./ai/promptDescription.js";

/** Cap for the tag value; head and tail are kept past it. */
export const CMD_TAG_MAX = 300;

/**
 * `text` inside `max` characters, start and end kept (`tail` is the end's share). Masking runs later,
 * on the finished prompt, and finds a password or an encoded block by the word in front of it; a cut
 * that parts the two would send the rest in clear. So a text that must be cut loses its secrets and
 * encoded blocks FIRST, one way, also when masking is off for the case (a row renderer does not know
 * that setting). A text that fits is returned as it is: the normal pass reads it whole.
 */
export function maskThenClip(text: string, max: number, tail?: number): string {
  return text.length <= max ? text : plainHeadAndTail(maskForCut(text), max, tail);
}

/** One line, no angle brackets (the tag delimiters), no control characters. */
export function cleanTagText(v: string): string {
  return v
    .replace(/\s+/gu, " ")
    .replace(/[<>\u0000-\u001f\u007f]/gu, "")
    .replace(/\s+/gu, " ")
    .trim();
}

/** The file name at the end of a Windows or POSIX path. */
function baseName(p: string): string {
  const cut = Math.max(p.lastIndexOf("\\"), p.lastIndexOf("/"));
  return cut >= 0 ? p.slice(cut + 1) : p;
}

/** The image names this row already carries, lowercased. */
function knownImages(e: ForensicEvent): Set<string> {
  const names = new Set<string>();
  for (const v of [e.processName, e.path ? baseName(e.path) : undefined]) {
    const n = (v ?? "").trim().toLowerCase();
    if (n) names.add(n);
  }
  return names;
}

/** The command line without a leading image path that repeats the row's image; else unchanged. */
function stripRepeatedImage(cmd: string, e: ForensicEvent): string {
  const lower = cmd.toLowerCase();
  const fullPath = (e.path ?? "").trim().toLowerCase();
  // A bare image path with spaces (C:\Program Files\…) cannot be split on whitespace.
  if (fullPath) {
    for (const lead of [`"${fullPath}"`, fullPath]) {
      if (lower.startsWith(lead) && /^(\s|$)/u.test(cmd.slice(lead.length))) {
        return cmd.slice(lead.length).trim();
      }
    }
  }
  const m = /^(?:"([^"]*)"|(\S+))(?=\s|$)/u.exec(cmd);
  if (!m) return cmd;
  const first = (m[1] ?? m[2] ?? "").toLowerCase();
  const names = knownImages(e);
  const base = baseName(first);
  if (names.has(base) || names.has(`${base}.exe`)) return cmd.slice(m[0].length).trim();
  return cmd;
}

// A synthesis renders this tag for every row, twice, and one agent or script starts the same command
// thousands of times. Masking is pure, so a text already masked is not read again. Emptied when full.
const MASKED_MAX_TOTAL_CHARS = 8_000_000;
const MASKED_MAX_CHARS = 4_000;
const maskedTexts = new Map<string, string>();
let maskedChars = 0;

function maskOnce(text: string): string {
  const known = maskedTexts.get(text);
  if (known !== undefined) return known;
  const masked = maskForCut(text);
  if (text.length > MASKED_MAX_CHARS) return masked;
  const size = text.length + masked.length;
  if (maskedChars + size > MASKED_MAX_TOTAL_CHARS) {
    maskedTexts.clear();
    maskedChars = 0;
  }
  maskedTexts.set(text, masked);
  maskedChars += size;
  return masked;
}

/** The arguments as the tag prints them: one line, without the image the row already names. */
const tagArgs = (cmd: string, e: ForensicEvent): string =>
  cleanTagText(stripRepeatedImage(cleanTagText(cmd), e));

/**
 * `args` (the tag form of `cmd`), or the tag form of the MASKED command when masking finds more in the
 * whole command than in `args`: `-p<password>` says nothing without `mysql` in front of it. Any other
 * command stays as it is, so the normal pass still gives its values their own tokens.
 */
function argsKeepingMasks(cmd: string, args: string, e: ForensicEvent): string {
  const oneLine = cleanTagText(cmd);
  // Read as stored and as one line: a bracket or a line break can hide a program name in either form.
  const stored = cleanTagText(maskOnce(cmd));
  const masked = oneLine === cmd ? stored : maskOnce(stored);
  if (masked === oneLine) return args;
  const maskedArgs = tagArgs(masked, e);
  return maskOnce(args) === maskedArgs ? args : maskedArgs;
}

/**
 * `<cmd:ARGS>` for a row whose stored command line the 240-character description render hides;
 * "" when the row has no command line, only an image, or the render already shows the arguments.
 * `shown` is the description text the caller prints, for a caller with a wider budget.
 */
export function renderCommandLineTag(
  e: ForensicEvent,
  shown: string = plainPromptDescription(e.description),
): string {
  if (!e.commandLine) return "";
  const args = tagArgs(e.commandLine, e);
  if (!args) return "";
  if (cleanTagText(shown).includes(args)) return "";
  return `<cmd:${maskThenClip(argsKeepingMasks(e.commandLine, args, e), CMD_TAG_MAX)}>`;
}
