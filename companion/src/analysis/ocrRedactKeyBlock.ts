// Finds the lines of a private key block on a screenshot (#4285). OCR reads key text badly (low
// confidence, dropped and invented characters), so the rules here are loose on purpose and do not use
// the text redactor's exact line shapes.
//
// PURE — no I/O.

import type { OcrWord } from "./ocrRedact.js";

/** A stretch of one OCR line with no wide gap in it: one column of one window. */
export interface Segment {
  words: OcrWord[];
  text: string;
  left: number;
  right: number;
  top: number;
  height: number;
}

// Dashes, "I" and "V" are what OCR misreads in a marker line. PRIVATE is required: a certificate or
// public key block is not a secret.
const marker = (edge: string) =>
  new RegExp(`[-–—_=~]{2,}\\s*${edge}[A-Z0-9 ]{0,40}PR[I1l|!]VATE\\s*KE[YV]`, "i");
const BEGIN = marker("BEG[I1l|!]N");
const END = marker("END");
const HEADER = /^\W{0,4}(?:Proc-?Type|DEK-?Info|Comment|Version|Charset|Hash|MessageID)\s*:/i;
const MAX_BLOCK_LINES = 150; // a 4096-bit key is about 50 lines

const overlaps = (a: Segment, b: Segment) => a.left < b.right && b.left < a.right;

/** One run of base64: the last line of a key, which can be any length. */
function isShortKeyLine(segment: Segment): boolean {
  const words = segment.words.map((w) => w.text).filter((w) => /[A-Za-z0-9+/=]/.test(w));
  return words.length === 1 && /^[A-Za-z0-9+/]+={0,2}$/.test(words[0]);
}

/** Long, mostly base64, mixed classes and few spaces: key text as OCR reads it. */
function isKeyLine(segment: Segment): boolean {
  if (HEADER.test(segment.text)) return true;
  const words = segment.words
    .map((w) => w.text)
    .filter((w, i) => /[A-Za-z0-9+/=]/.test(w) && !(i === 0 && /^\d{1,4}:?$/.test(w)));
  const all = words.join("");
  const text = all.replace(/[^A-Za-z0-9+/=]/g, "");
  return (
    text.length >= 16 &&
    text.length >= all.length * 0.85 &&
    text.length >= words.length * 8 &&
    /[A-Z]/.test(text) &&
    /[a-z]/.test(text) &&
    /[0-9+/]/.test(text)
  );
}

/** The segments under a BEGIN line: up to its END line, or for as long as they look like key text. */
function downFrom(begin: Segment, below: readonly Segment[]): Segment[] {
  const column = below.filter((s) => overlaps(begin, s)).slice(0, MAX_BLOCK_LINES);
  const end = column.findIndex((s) => END.test(s.text));
  const next = column.findIndex((s) => BEGIN.test(s.text));
  if (end >= 0 && (next < 0 || end <= next)) return [begin, ...column.slice(0, end + 1)];
  let stop = column.findIndex((s) => !isKeyLine(s));
  if (stop > 0 && isShortKeyLine(column[stop])) stop += 1; // the last line, with END misread
  return [begin, ...column.slice(0, stop < 0 ? column.length : stop)];
}

/** The key lines above an END line whose BEGIN line is scrolled off. */
function upFrom(end: Segment, above: readonly Segment[]): Segment[] {
  const column = above
    .filter((s) => overlaps(end, s))
    .reverse()
    .slice(0, MAX_BLOCK_LINES);
  const stop = column.findIndex((s, i) => !(isKeyLine(s) || (i === 0 && isShortKeyLine(s))));
  return [end, ...column.slice(0, stop < 0 ? column.length : stop)];
}

/** The segments of each private key block. `segments` are in top-to-bottom order. */
export function findKeyBlocks(segments: readonly Segment[]): Segment[][] {
  const blocks: Segment[][] = [];
  const taken = new Set<Segment>();
  const add = (block: Segment[]) => {
    for (const s of block) taken.add(s);
    blocks.push(block);
  };
  segments.forEach((s, i) => {
    if (BEGIN.test(s.text)) add(downFrom(s, segments.slice(i + 1)));
  });
  segments.forEach((s, i) => {
    if (!taken.has(s) && END.test(s.text)) add(upFrom(s, segments.slice(0, i)));
  });
  return blocks;
}
