// A private key printed to a log is one row per line, and no body row holds the BEGIN line that the
// masking knows a key by (#4277). The rows of a case give that context, and so does the whole text of a
// file or a paste (#4284): these functions collect the key lines from them and hide them in text on its
// way to the AI. Stored rows and texts are never changed. Pure.

import { KEY_BEGIN, PUTTY_KEY_BEGIN, SECRET_PLACEHOLDER, WRITTEN_BREAK } from "./anonSecrets.js";
import type { ForensicEvent } from "./stateTypes.js";

/** A key line can reach the case this long after the first line of its key. */
export const KEY_WINDOW_MS = 60_000;
/** The line widths of PEM and PuTTY (64), OpenSSH (70) and PGP or MIME (76). */
const FULL_WIDTHS: readonly number[] = [64, 70, 76];
/** A shorter last line than this is left: a shorter run could be an ordinary word of the same program. */
const SHORT_MIN = 16;

const HINT = /PRIVATE KEY|Private-Lines:/;
const BEGIN = new RegExp(`${KEY_BEGIN}|${PUTTY_KEY_BEGIN}`);
const END_MARK = "-{4,5} ?END [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?(?: ?-{4,5})?";
const HOLDS_END = new RegExp(`${END_MARK}|Private-MAC:`);
const LAST_MARK = new RegExp(`${END_MARK}|Private-MAC: [0-9a-f]+`, "g");
/**
 * Base64 characters in a row. A line break written out before them ("\n", "`n", "#012") is not a part of
 * them, though it ends in characters that are base64 too (#4368).
 */
const RUN = /(?<![\\`](?=[rn])|#(?=01[25])|#0(?=1[25])|#01(?=[25]))[A-Za-z0-9+/]+={0,2}/g;

export interface Span {
  readonly from: number;
  readonly to: number;
}

const hostOf = (e: ForensicEvent): string => (e.asset ?? "").trim().toLowerCase();

/** When a row happened; a folded row covers its first to its last time. An undated row has NaN. */
export function spanOf(e: ForensicEvent): Span {
  const from = Date.parse(e.timestamp);
  const end = Date.parse(e.endTimestamp ?? "");
  return { from, to: Number.isFinite(end) ? Math.max(from, end) : from };
}

/** Base64 as random bytes make it: not a word, and not a hash in hex. */
const looksRandom = (run: string): boolean => /[a-z]/.test(run) && /[A-Z]/.test(run) && /[0-9+/=]/.test(run);

/** By host, the times at which the lines of a key can follow its first line. */
function keyWindows(events: readonly ForensicEvent[]): Map<string, Span[]> {
  const windows = new Map<string, Span[]>();
  for (const e of events) {
    const text = e.description;
    if (!HINT.test(text) || !BEGIN.test(text) || HOLDS_END.test(text)) continue;
    const { from, to } = spanOf(e);
    const list = windows.get(hostOf(e)) ?? [];
    windows.set(hostOf(e), list);
    list.push({ from, to: to + KEY_WINDOW_MS });
  }
  return windows;
}

/** An undated first line covers only the undated rows of its host. */
function inWindow(e: ForensicEvent, windows: Map<string, Span[]>): boolean {
  const { from, to } = spanOf(e);
  return (windows.get(hostOf(e)) ?? []).some((w) =>
    Number.isFinite(w.from) ? from <= w.to && to >= w.from : !Number.isFinite(from),
  );
}

/** The full key lines one program printed on one host: rows with the same text around the line. */
interface Source {
  readonly widths: ReadonlySet<number>;
  readonly from: number;
}

/** The text a row has around one part of it: the same for every row of one program on one host. */
const around = (e: ForensicEvent, at: number, length: number): string =>
  JSON.stringify([hostOf(e), e.description.slice(0, at), e.description.slice(at + length)]);

/** By source, the time of its last END row. */
function keyEnds(rows: readonly ForensicEvent[]): Map<string, number> {
  const ends = new Map<string, number>();
  for (const e of rows) {
    if (!HINT.test(e.description) && !e.description.includes("Private-MAC")) continue;
    for (const match of e.description.matchAll(LAST_MARK)) {
      const id = around(e, match.index, match[0].length);
      const { to } = spanOf(e);
      ends.set(id, Math.max(ends.get(id) ?? to, to));
    }
  }
  return ends;
}

/** A run that can be the shorter last line of a key whose full lines have one of these widths. */
const isShortLine = (run: string, widths: ReadonlySet<number>): boolean =>
  run.length >= SHORT_MIN &&
  looksRandom(run) &&
  [...widths].some((width) => run.length < width && run.length % (width % 4 === 0 ? 4 : 2) === 0);

/** The shorter last lines: a row shaped like a full key line, before an END row shaped so too. */
function lastLines(rows: readonly ForensicEvent[], sources: ReadonlyMap<string, Source>): string[] {
  const ends = keyEnds(rows);
  if (!ends.size) return [];
  return rows.flatMap((e) =>
    [...e.description.matchAll(RUN)].flatMap((match) => {
      const run = match[0];
      if (run.length < SHORT_MIN) return [];
      const id = around(e, match.index, run.length);
      const source = sources.get(id);
      const end = ends.get(id);
      // An undated row passes the time checks: inWindow already held it to the undated first line.
      const { from } = spanOf(e);
      const inKey = source && end !== undefined && !(from < source.from) && !(from > end);
      return inKey && isShortLine(run, source.widths) ? [run] : [];
    }),
  );
}

/** The key lines the rows hold: those of the same host within a minute after a key's first line. */
export function keyRowValues(events: readonly ForensicEvent[]): string[] {
  const windows = keyWindows(events);
  if (!windows.size) return [];
  const rows = events.filter((e) => inWindow(e, windows));
  const values = new Set<string>();
  const sources = new Map<string, Source>();
  for (const e of rows) {
    for (const match of e.description.matchAll(RUN)) {
      const run = match[0];
      if (!FULL_WIDTHS.includes(run.length) || !looksRandom(run)) continue;
      values.add(run);
      const id = around(e, match.index, run.length);
      const known = sources.get(id);
      const { from } = spanOf(e);
      const widths = new Set(known?.widths).add(run.length);
      sources.set(id, { widths, from: Math.min(known?.from ?? from, from) });
    }
  }
  for (const line of lastLines(rows, sources)) values.add(line);
  return [...values];
}

/** The runs of a row with the width and the look of a full key line. */
const fullRuns = (e: ForensicEvent): string[] =>
  (e.description.match(RUN) ?? []).filter((run) => FULL_WIDTHS.includes(run.length) && looksRandom(run));

/**
 * The rows about to be sent that hold a full key line or an END line which no key start among `known`
 * explains: the BEGIN row can be in the raw record but not among the rows read.
 */
export function rowsWithoutKeyStart(
  sent: readonly ForensicEvent[],
  known: readonly ForensicEvent[],
): ForensicEvent[] {
  const shaped = sent.filter((e) => HOLDS_END.test(e.description) || fullRuns(e).length > 0);
  if (!shaped.length) return [];
  const values = new Set(keyRowValues(known));
  const windows = keyWindows(known);
  return shaped.filter((e) => {
    const full = fullRuns(e);
    return full.length ? full.some((run) => !values.has(run)) : !inWindow(e, windows);
  });
}

/**
 * What to hide when the rows around these could not be read: every full key line, and with an END line
 * among them every run that can be the shorter last line.
 */
export function keyShapedLines(rows: readonly ForensicEvent[]): string[] {
  const full = rows.flatMap(fullRuns);
  if (!rows.some((e) => HOLDS_END.test(e.description))) return full;
  const widths = new Set(FULL_WIDTHS);
  const short = rows.flatMap((e) => (e.description.match(RUN) ?? []).filter((r) => isShortLine(r, widths)));
  return [...full, ...short];
}

/** Words, names and numbers: the pieces a path or a long name is made of. */
const PIECE = /[A-Z]?[a-z]+|[A-Z]+|[0-9]+/g;
/** Random base64 changes case or kind about every second character, so its pieces are shorter. */
const WORD_MEAN = 3.5;
const REPEATED = /(.)\1{3}/;
/** A SHA-384 integrity value is base64 of the width of a key line. */
const DIGEST = /\bsha384[-:=][A-Za-z0-9+/]{64}(?![A-Za-z0-9+/])/gi;

const readsAsWords = (run: string): boolean => {
  if (REPEATED.test(run)) return false; // the zero bytes of a key file (AAAA), never a word
  const pieces = run.match(PIECE) ?? [];
  return pieces.join("").length >= WORD_MEAN * pieces.length;
};

/** Base64 of UTF-16 text, as an encoded PowerShell command is: every second byte is zero. */
const isUtf16Text = (run: string): boolean => {
  const high = Buffer.from(run, "base64").filter((_, i) => i % 2 === 1);
  return high.filter((byte) => byte === 0).length >= high.length * 0.9;
};

/** The END mark on the next line, the line break real or written out as an import stores it ("\n", "#012"). */
const THEN_END = new RegExp(`(?:\\s|${WRITTEN_BREAK})*(?:${END_MARK}|Private-MAC:)`, "y");

/** The runs a row holds right before the END mark of a key: the last line of it, word-shaped or not. */
const runsBeforeEnd = (rows: readonly ForensicEvent[]): Set<string> =>
  new Set(
    rows.flatMap((e) =>
      [...e.description.matchAll(RUN)].flatMap((match) => {
        THEN_END.lastIndex = match.index + match[0].length;
        return THEN_END.test(e.description) ? [match[0]] : [];
      }),
    ),
  );

/**
 * The key lines of promoted rows that no BEGIN row explains (#4291): a row moved alone from the
 * super-timeline has only its own shape to say what it is. Rows that were not promoted are left, and so
 * are a digest, a path or a name, and an encoded command. A run right before an END mark is the last
 * line of a key, so its shape is not judged (#4368).
 */
export function promotedKeyLines(rows: readonly ForensicEvent[]): string[] {
  const promoted = rows
    .filter((e) => e.promotedAt)
    .map((e) => ({ ...e, description: e.description.replace(DIGEST, "") }));
  if (!promoted.length) return [];
  const open = rowsWithoutKeyStart(promoted, rows);
  const last = runsBeforeEnd(open);
  return keyShapedLines(open).filter((run) => last.has(run) || (!readsAsWords(run) && !isUtf16Text(run)));
}

/** Replaces each full-width value inside a run that has more text glued to it. */
function hideGlued(run: string, values: ReadonlySet<string>): string {
  let out = "";
  let copied = 0;
  for (let at = 0; at < run.length; at++) {
    const width = FULL_WIDTHS.find((w) => values.has(run.slice(at, at + w)));
    if (!width) continue;
    out += run.slice(copied, at) + SECRET_PLACEHOLDER;
    copied = at + width;
    at = copied - 1;
  }
  return out + run.slice(copied);
}

/** A key in a text ends after this many lines that hold no full key line. */
const GAP_MAX = 50;
/** The shorter last line of a key follows its last full line closely. */
const SHORT_GAP = 5;
/** What may follow the last line of a key that ends its own line: a closing quote, bracket or comma. */
const CLOSERS = /^["'}\],;\s]*$/;
/** A certificate or a public key starts: the private key in front of it is over. */
const OTHER_BEGIN = /-{4,5} ?BEGIN /;

/** The key being read from a text. */
interface OpenKey {
  readonly widths: Set<number>;
  /** Lines since the last full key line. */
  gap: number;
  /** What the last full line holds after its key run: the other columns of a CSV row stay the same. */
  after: string;
  /** Runs that are the last line only if the END line comes next. */
  pending: string[];
}

const newKey = (): OpenKey => ({ widths: new Set(), gap: 0, after: "", pending: [] });

/** Adds the key lines of one line of an open key to `values`. */
function readKeyLine(body: string, key: OpenKey, values: Set<string>): void {
  const short: string[] = [];
  let full = false;
  key.gap++;
  for (const match of body.matchAll(RUN)) {
    const run = match[0];
    const after = body.slice(match.index + run.length).trimEnd();
    if (FULL_WIDTHS.includes(run.length) && looksRandom(run)) {
      values.add(run);
      key.widths.add(run.length);
      key.gap = 0;
      key.after = after;
      full = true;
    } else if (isShortLine(run, key.widths)) {
      short.push(run);
      if (key.gap <= SHORT_GAP && (after === key.after || CLOSERS.test(after))) values.add(run);
    }
  }
  if (full || short.length) key.pending = short;
}

/**
 * A text cut to its length limit can end inside a key line, and then no full line is ever known for
 * that piece (#4287): the run that ends the text, on the line after the last full key line.
 */
function cutLine(text: string, key: OpenKey): string | null {
  if (!key.widths.size || key.gap > 1) return null;
  const last = text.slice(text.lastIndexOf("\n") + 1);
  const match = [...last.matchAll(RUN)].at(-1);
  if (!match || match.index + match[0].length !== last.length) return null;
  return match[0].length >= SHORT_MIN && looksRandom(match[0]) ? match[0] : null;
}

/**
 * The key lines of a whole text, by position: the lines after a key's BEGIN line, up to its END line,
 * the next BEGIN line, or a long run of lines with no key line. No BEGIN line, no key lines. A text
 * that ends inside a key also gives the piece of a line it ends with.
 */
export function textKeyLines(text: string): string[] {
  if (!HINT.test(text)) return [];
  const values = new Set<string>();
  let key: OpenKey | null = null;
  const whole = text.trimEnd();
  for (const line of whole.split("\n")) {
    const begin = HINT.test(line) ? BEGIN.exec(line) : null;
    if (begin) key = newKey();
    else if (OTHER_BEGIN.test(line)) key = null;
    if (!key) continue;
    const rest = begin ? line.slice(begin.index + begin[0].length) : line;
    const end = HOLDS_END.exec(rest);
    readKeyLine(end ? rest.slice(0, end.index) : rest, key, values);
    if (end) for (const run of key.pending) values.add(run);
    if (end || key.gap > GAP_MAX) key = null;
  }
  const cut = key && cutLine(whole, key);
  if (cut) values.add(cut);
  return [...values];
}

/** Adds one value to the list the map holds for `head`. */
function addTo(map: Map<string, string[]>, head: string, value: string): void {
  const list = map.get(head);
  if (list) list.push(value);
  else map.set(head, [value]);
}

/**
 * Whether a run is the start or the end of a known key line: the piece a cut leaves (#4287). The lines
 * are listed by their first and last characters, as keys of one type and size start alike.
 */
function pieceOf(values: ReadonlySet<string>): (run: string) => boolean {
  const starts = new Map<string, string[]>();
  const ends = new Map<string, string[]>();
  for (const value of values) {
    addTo(starts, value.slice(0, SHORT_MIN), value);
    addTo(ends, value.slice(-SHORT_MIN), value);
  }
  return (run) =>
    run.length >= SHORT_MIN &&
    ((starts.get(run.slice(0, SHORT_MIN))?.some((v) => v.startsWith(run)) ?? false) ||
      (ends.get(run.slice(-SHORT_MIN))?.some((v) => v.endsWith(run)) ?? false));
}

/** Hides the key lines of these rows, and these lines, in a text. null when there are none. */
export function keyRowMasker(
  events: readonly ForensicEvent[],
  lines: readonly string[] = [],
): ((text: string) => string) | null {
  const values = new Set([...keyRowValues(events), ...lines]);
  if (!values.size) return null;
  const isPiece = pieceOf(values);
  return (text) =>
    text.replace(RUN, (run) => {
      if (values.has(run) || isPiece(run)) return SECRET_PLACEHOLDER;
      return run.length > FULL_WIDTHS[0] ? hideGlued(run, values) : run;
    });
}
