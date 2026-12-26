// Words judged together on a screenshot (#4285). The per-word pass (ocrRedact.ts) misses a secret
// that only the words around it give away: the value after a password option or label, a token after
// "Bearer", the lines of a private key, and a known name or custom value of several words. Here the
// words of one line are read as one text, a wrapped line is read with the next, and a key block is
// read as a whole. Every match is painted whatever its OCR confidence.
//
// PURE — no I/O.

import type { AnonPolicy, KnownEntities, CustomEntity } from "./anonymize.js";
import { compileCustomEntities, findCustomSpans, type CompiledCustom } from "./anonCustomSpans.js";
import { locateSecrets } from "./anonSecretLocate.js";
import { redactToSentinel } from "./anonSecretCustom.js";
import { findKeyBlocks, type Segment } from "./ocrRedactKeyBlock.js";
import type { OcrWord } from "./ocrRedact.js";

export interface LineHits {
  /** Words to paint. */
  words: Set<OcrWord>;
  /** The painted words that are secret text: their text must not be kept or logged. */
  secrets: Set<OcrWord>;
  /** One rectangle over each private key block, so characters OCR did not read are covered too. */
  blocks: OcrWord["bbox"][];
}

// A gap wider than this many line heights starts another column or window.
const COLUMN_GAP = 3;
// "Password          : value" is padded on purpose: after a label mark a wider gap still joins.
const LABEL_GAP = 12;
// A line this long that reaches the right edge of the screenshot is taken as wrapped. The edge is
// this many line heights wide, for a scrollbar and the window's own padding.
const WRAP_LENGTH = 40;
const EDGE = 4;
const BARE_SECRET_OPTION = /(?:^|\s)(?:-p|--?(?:pass(?:word|wd)?|pw|token|secret|api-?key))$/i;
const SENTINEL = "\uE000";

function toSegment(words: OcrWord[], height: number): Segment {
  return {
    words,
    text: words.map((w) => w.text).join(" "),
    left: words[0].bbox.x,
    right: Math.max(...words.map((w) => w.bbox.x + w.bbox.w)),
    top: Math.min(...words.map((w) => w.bbox.y)),
    height,
  };
}

/** The columns of one OCR line. */
function splitColumns(line: OcrWord[]): Segment[] {
  const words = [...line].sort((a, b) => a.bbox.x - b.bbox.x);
  const height = Math.max(...words.map((w) => w.bbox.h));
  const columns: OcrWord[][] = [];
  let previous: OcrWord | undefined;
  for (const word of words) {
    const gap = previous ? word.bbox.x - (previous.bbox.x + previous.bbox.w) : Infinity;
    const label = previous !== undefined && (/[:=]$/.test(previous.text) || /^[:=]/.test(word.text));
    if (gap > height * (label ? LABEL_GAP : COLUMN_GAP)) columns.push([]);
    columns[columns.length - 1].push(word);
    previous = word;
  }
  return columns.map((c) => toSegment(c, height));
}

/** The column segments of every OCR line, top to bottom. A word with no line id stands alone. */
function segmentsOf(words: readonly OcrWord[]): Segment[] {
  const lines = new Map<number | OcrWord, OcrWord[]>();
  for (const w of words) {
    if (!w.text.trim()) continue;
    const key = w.line ?? w;
    const line = lines.get(key);
    if (line) line.push(w);
    else lines.set(key, [w]);
  }
  return [...lines.values()].flatMap(splitColumns).sort((a, b) => a.top - b.top || a.left - b.left);
}

/** The line that carries on a wrapped one: the next line down at the same left edge. */
function continuationOf(segment: Segment, segments: readonly Segment[], width: number): Segment | undefined {
  const near = segment.height * 2;
  const sameColumn = (s: Segment) => Math.abs(s.left - segment.left) <= near;
  // Something further right on the same row: the option did not reach the edge of its window.
  const beside = segments.some((s) => s.left >= segment.right && Math.abs(s.top - segment.top) * 2 <= near);
  const wraps =
    (!beside && BARE_SECRET_OPTION.test(segment.text)) ||
    (segment.text.length >= WRAP_LENGTH && segment.right >= width - segment.height * EDGE);
  if (!wraps) return undefined;
  return segments.find(
    (s) => sameColumn(s) && s.top > segment.top && s.top - segment.top <= segment.height * 2.5,
  );
}

interface Matchers {
  secrets: boolean;
  names: CompiledCustom;
}

/** Known account names and user names of several words, and every custom value. */
function nameMatchers(policy: AnonPolicy, known: KnownEntities): CompiledCustom {
  const suppressed = new Set((known.suppressed ?? []).map((s) => s.toLowerCase()));
  const accounts = !policy.categories.USER
    ? []
    : [...known.accounts, ...(known.usernames ?? [])]
        .flatMap((a) => [a, a.slice(a.lastIndexOf("\\") + 1)])
        .filter((a) => /\s/.test(a) && !suppressed.has(a.toLowerCase()));
  const entities: CustomEntity[] = [
    ...(known.custom ?? []),
    ...accounts.map((value) => ({ value, category: "USER" as const })),
  ];
  return compileCustomEntities(entities, policy.maskPublicIps, policy.categories);
}

interface Span {
  start: number;
  end: number;
  secret: boolean;
}

/** The secrets and several-word names in one line of text. */
function spansOf(text: string, m: Matchers): Span[] {
  const names = findCustomSpans(text, m.names).map((s) => ({ ...s, secret: false }));
  if (!m.secrets) return names;
  const redacted = redactToSentinel(text, SENTINEL);
  if (redacted === text) return names;
  const located = locateSecrets(text, redacted, SENTINEL);
  // Fail closed: a redaction that cannot be placed paints the whole line.
  const secrets = located ? located.map((s) => s.loose) : [{ start: 0, end: text.length }];
  return [...names, ...secrets.map((s) => ({ start: s.start, end: s.end, secret: true }))];
}

/** Add the words of each match. `seam` > 0 keeps only matches that reach the second line. */
function collect(words: readonly OcrWord[], glue: string, seam: number, m: Matchers, hits: LineHits): void {
  const first = words
    .slice(0, seam)
    .map((w) => w.text)
    .join(" ");
  const second = words
    .slice(seam)
    .map((w) => w.text)
    .join(" ");
  const text = seam > 0 ? `${first}${glue}${second}` : second;
  const starts: number[] = [];
  let at = 0;
  words.forEach((w, i) => {
    if (seam > 0 && i === seam) at = first.length + glue.length;
    starts.push(at);
    at += w.text.length + 1;
  });
  for (const span of spansOf(text, m)) {
    // Glued with no space, only a match that crosses the seam is real.
    if (seam > 0 && (span.end <= first.length || (glue === "" && span.start >= first.length))) continue;
    const covered = words.filter((w, i) => starts[i] < span.end && span.start < starts[i] + w.text.length);
    // A one-word name is the per-word pass's work, with its confidence floor.
    if (!span.secret && covered.length < 2) continue;
    for (const w of covered) {
      hits.words.add(w);
      if (span.secret) hits.secrets.add(w);
    }
  }
}

function blockRect(block: readonly Segment[]): OcrWord["bbox"] {
  const boxes = block.flatMap((s) => s.words.map((w) => w.bbox));
  const x = Math.min(...boxes.map((b) => b.x));
  const y = Math.min(...boxes.map((b) => b.y));
  return {
    x,
    y,
    w: Math.max(...boxes.map((b) => b.x + b.w)) - x,
    h: Math.max(...boxes.map((b) => b.y + b.h)) - y,
  };
}

/** Everything on a screenshot `width` pixels wide that only shows when words are read together. */
export function findLineHits(
  words: readonly OcrWord[],
  policy: AnonPolicy,
  known: KnownEntities,
  width = Infinity,
): LineHits {
  const hits: LineHits = { words: new Set(), secrets: new Set(), blocks: [] };
  const segments = segmentsOf(words);
  const m: Matchers = { secrets: policy.redactSecrets, names: nameMatchers(policy, known) };
  for (const segment of segments) {
    collect(segment.words, "", 0, m, hits);
    const next = continuationOf(segment, segments, width);
    if (!next) continue;
    const joined = [...segment.words, ...next.words];
    // "" rejoins a split token; " " rejoins an option and its value.
    for (const glue of ["", " "]) collect(joined, glue, segment.words.length, m, hits);
  }
  if (!policy.redactSecrets) return hits;
  for (const block of findKeyBlocks(segments)) {
    for (const w of block.flatMap((s) => s.words)) {
      hits.words.add(w);
      hits.secrets.add(w);
    }
    hits.blocks.push(blockRect(block));
  }
  return hits;
}
