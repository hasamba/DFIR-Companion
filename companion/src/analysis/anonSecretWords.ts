// The words of one command, for the passes that know a password by its place in the command (#4256).
// They are read lazily and forward only, so a pass that stops early reads no more text than it needs.
//
// PURE — no I/O.

import { type Span, readValueQuoted } from "./anonSecretValues.js";

/** One word: [from, after) as written, [start, end) without the quotes around it. */
export interface Word {
  from: number;
  start: number;
  end: number;
  after: number;
}

/** What ends a command, or a word in it. */
const WORD_STOP = /[\s;|&<>…]/;
const isBlank = (ch: string): boolean => ch === " " || ch === "\t";

/** The quote that stands at `i`, as written (`"`, `'`, `\"`), or "". */
export function quoteAt(text: string, i: number): string {
  const at = text[i] === "\\" ? i + 1 : i;
  return text[at] === '"' || text[at] === "'" ? text.slice(i, at + 1) : "";
}

/** True when the word stands in quotes of its own. */
export const isQuoted = (word: Word): boolean => word.from !== word.start;

// A quote with nothing or a JSON sign behind it closes the command; it does not open a word.
const closesCommand = (text: string, i: number, quote: string): boolean =>
  /^(?:$|[\s,}\])])/.test(text.slice(i + quote.length, i + quote.length + 1));

/** The end of the bare word at `from`, and whether a quote that closes the command stands there. */
function bareEnd(text: string, from: number): { end: number; closed: boolean } {
  let i = from;
  while (i < text.length && !WORD_STOP.test(text[i])) {
    if (!quoteAt(text, i)) {
      i += 1;
      continue;
    }
    // --user="a b", -p"a b", -hp"a b": the quote belongs to the value of an option.
    const opens = /[=:]/.test(text[i - 1]) || (i - from <= 3 && /^-(?:[a-z]|hp)$/i.test(text.slice(from, i)));
    const quoted = opens ? readValueQuoted(text, i) : null;
    if (!quoted) return { end: i, closed: true };
    i = quoted.after;
  }
  return { end: i, closed: false };
}

/** The words from `at` up to a line break, a shell sign, "…" or the quote that closes the command. */
export function* wordsAt(text: string, at: number): Generator<Word> {
  let i = at;
  for (;;) {
    while (isBlank(text[i])) i += 1;
    if (i >= text.length || WORD_STOP.test(text[i])) return;
    const quote = quoteAt(text, i);
    if (quote) {
      const quoted = closesCommand(text, i, quote) ? null : readValueQuoted(text, i);
      if (!quoted) return;
      yield { from: i, start: quoted.span[0], end: quoted.span[1], after: quoted.after };
      i = quoted.after;
      if (i < text.length && !/\s/.test(text[i])) return;
      continue;
    }
    const { end, closed } = bareEnd(text, i);
    if (text[end] === ">" && end - i === 1 && /\d/.test(text[i])) return; // 2>&1
    if (end > i) yield { from: i, start: i, end, after: end };
    if (closed) return;
    i = end;
  }
}

/** [start, end) without the quotes written around the value of an option. */
export function insideQuotes(text: string, start: number, end: number): Span {
  const quote = quoteAt(text, start);
  return quote && end - start >= 2 * quote.length && text.startsWith(quote, end - quote.length)
    ? [start + quote.length, end - quote.length]
    : [start, end];
}

/** `text` with each span, in text order, replaced. A span that overlaps the one before joins it. */
export function replaceSpans(text: string, spans: readonly Span[], placeholder: string): string {
  let out = "";
  let last = 0;
  for (const [start, end] of spans) {
    if (end <= start || end <= last || text.slice(start, end) === placeholder) continue;
    if (start >= last) out += text.slice(last, start) + placeholder;
    last = end;
  }
  return out + text.slice(last);
}
