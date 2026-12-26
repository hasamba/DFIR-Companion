// Bounded search over analyst-pasted text. Pure and streaming: one pass over the
// string by line offsets, no array of all lines, no regex built from model input.

import { KEY_BEGIN, PUTTY_KEY_BEGIN, SECRET_PLACEHOLDER } from "../../anonSecrets.js";
import { cutMiddle, keyBeginAbove } from "../../cutMasked.js";

export const WATSON_PASTE_MAX_BYTES = 50 * 1024 * 1024;

const DEFAULT_MAX_LINES = 200;
const DEFAULT_CONTEXT = 1;
const EXCERPT_MAX_CHARS = 24000;
const LINE_MAX_CHARS = 2000;
const CLIP_MARK = " …[clipped]";
const CLIP_LEAD = "…[clipped] ";
const HOLDS_KEY_BEGIN = new RegExp(`${KEY_BEGIN}|${PUTTY_KEY_BEGIN}`);

export interface PasteSearchResult {
  excerpt: string;
  matchedLines: number;
  truncated: boolean;
  /** 1-based numbers of the matching lines written to the excerpt (context lines not counted). */
  emittedMatchLines: number[];
}

interface Span {
  n: number;
  start: number;
  end: number;
}

export function searchPaste(
  text: string,
  terms: readonly string[],
  opts: { maxLines?: number; context?: number } = {},
): PasteSearchResult {
  const needles = terms.map((t) => t.trim().toLowerCase()).filter((t) => t.length > 0);
  if (needles.length === 0 || text.length === 0) {
    return { excerpt: "", matchedLines: 0, truncated: false, emittedMatchLines: [] };
  }
  const maxLines = Math.max(1, Math.floor(opts.maxLines ?? DEFAULT_MAX_LINES));
  const context = Math.max(0, Math.floor(opts.context ?? DEFAULT_CONTEXT));

  const out: string[] = [];
  let chars = 0;
  let closed = false; // line or char cap reached
  let truncated = false;
  let matchedLines = 0;
  const emittedMatchLines: number[] = [];
  let afterLeft = 0;
  let keyBeginRow: Span | undefined; // the last written row that shows the BEGIN line of a key
  const before: Span[] = []; // sliding window of unemitted preceding lines

  /** Writes one row; false when a cap stopped it. */
  const emit = (s: Span): boolean => {
    if (closed) {
      truncated = true;
      return false;
    }
    let body = text.slice(s.start, s.end);
    const keyBegin = keyBeginAbove(text, s.start, s.end);
    // Masking hides the rows of a key only below its BEGIN line. Without that line, hide the row here
    // (#4222), and keep its number: Watson cites rows by it.
    const beginShown = keyBeginRow && keyBegin >= keyBeginRow.start && keyBegin < keyBeginRow.end;
    if (keyBegin >= 0 && !beginShown) body = SECRET_PLACEHOLDER;
    if (body.length > LINE_MAX_CHARS) {
      body = clipAround(body, needles);
      truncated = true;
    }
    const row = `${s.n}: ${body}`;
    if (out.length >= maxLines || chars + row.length + 1 > EXCERPT_MAX_CHARS) {
      closed = true;
      truncated = true;
      return false;
    }
    out.push(row);
    if (HOLDS_KEY_BEGIN.test(body)) keyBeginRow = s;
    chars += row.length + 1;
    return true;
  };

  let pos = 0;
  let n = 0;
  while (pos < text.length) {
    let end = text.indexOf("\n", pos);
    if (end === -1) end = text.length;
    n++;
    const contentEnd = end > pos && text[end - 1] === "\r" ? end - 1 : end;
    const span: Span = { n, start: pos, end: contentEnd };
    const lower = text.slice(pos, contentEnd).toLowerCase();
    if (needles.some((t) => lower.includes(t))) {
      matchedLines++;
      if (!closed) {
        for (const b of before) emit(b);
        if (emit(span)) emittedMatchLines.push(n);
      } else {
        truncated = true;
      }
      before.length = 0;
      afterLeft = context;
    } else if (afterLeft > 0) {
      emit(span);
      afterLeft--;
    } else if (context > 0) {
      before.push(span);
      if (before.length > context) before.shift();
    }
    pos = end + 1;
  }
  return { excerpt: out.join("\n"), matchedLines, truncated, emittedMatchLines };
}

/**
 * A LINE_MAX_CHARS window centred on the line's first match, marked on each side it cuts. Masking runs
 * later, on the finished message, so the cut must not part a password from its key (#4211).
 */
function clipAround(body: string, needles: readonly string[]): string {
  const lower = body.toLowerCase();
  const hits = needles.map((t) => lower.indexOf(t)).filter((i) => i >= 0);
  const cut = cutMiddle(body, hits.length ? Math.min(...hits) : 0, LINE_MAX_CHARS);
  return `${cut.before ? CLIP_LEAD : ""}${cut.text}${cut.after ? CLIP_MARK : ""}`;
}

export function pasteHead(text: string, maxChars = 6000): string {
  const out: string[] = [];
  let used = 0;
  let pos = 0;
  let n = 0;
  while (pos < text.length) {
    let end = text.indexOf("\n", pos);
    if (end === -1) end = text.length;
    n++;
    const contentEnd = end > pos && text[end - 1] === "\r" ? end - 1 : end;
    const row = `${n}: ${text.slice(pos, Math.min(contentEnd, pos + maxChars))}`;
    const cost = row.length + (out.length > 0 ? 1 : 0);
    if (used + cost > maxChars) {
      if (out.length === 0) out.push(row.slice(0, maxChars)); // one over-long first line
      break;
    }
    out.push(row);
    used += cost;
    pos = end + 1;
  }
  return out.join("\n");
}
