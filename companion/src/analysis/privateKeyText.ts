// A private key written as text (#4254), over several output lines or on one line with its line ends
// written out. The transcript reader feeds it one line at a time; the log importers use
// privateKeySignal below (#4263). The value is never returned. Pure, no AI.

import { createHash } from "node:crypto";
import { KEY_BEGIN, KEY_HEADER_NAMES, PUTTY_KEY_BEGIN } from "./anonSecrets.js";
import type { Severity } from "./stateTypes.js";

/** One key that was shown. The shape of a PrintedSecret (printedSecrets.ts). */
export interface ShownPrivateKey {
  kind: string;
  label: string;
  severity: Severity;
  mitre: string[];
  /** SHA-256 of the key text: tells two keys apart. */
  id: string;
}

const PRIVATE_KEY = "T1552.004";

const digest = (value: string): string => createHash("sha256").update(value).digest("hex");

// `Get-Content id_rsa` prints one line of the file per output line, so no single line is the secret. The
// first line of a key only says that one follows: a search for key files prints many of those.

const KEY_START = new RegExp(`${KEY_BEGIN}|${PUTTY_KEY_BEGIN}`, "g");
const KEY_END = /-{4,5} ?END [A-Z0-9 ]{0,32}PRIVATE KEY/;
const KEY_HEADER = new RegExp(`^(?:${KEY_HEADER_NAMES}):(?: |$)`);
const KEY_ROW = /^[A-Za-z0-9+/]{16,}={0,2}$/;
// A line end written out, as JSON holds a whole key on one line (also JSON inside a string), or as
// PowerShell writes it inside a string (#4276).
const WRITTEN_BREAK = /\\{1,8}[rn]|`[rn]/;
const WRITTEN_BREAK_OR_BLANK = /\\{1,8}[rn]|`[rn]|\s+/;
/** More than an 8192-bit key has. */
const KEY_ROWS_MAX = 200;
/** Less key text than this shows no key. An elliptic-curve key can be one row of about 50 characters. */
const KEY_TEXT_MIN = 40;
/** One character over and over stands in for a key. */
const PLACEHOLDER_ROWS = /^(.)\1*$/;

/** Reads output lines in order and reports each private key they show, at the place of its first line. */
export class PrivateKeyTextScan<Place extends object> {
  private open: { place: Place; rows: string[] } | null = null;

  /** Reads one line; returns the keys that ended on it. `place` is asked for only where a key starts. */
  read(line: string, place: () => Place): (ShownPrivateKey & Place)[] {
    const starts = [...line.matchAll(KEY_START)];
    const found = this.rows(line.slice(0, starts[0]?.index));
    starts.forEach((start, i) => {
      found.push(...this.end());
      this.open = { place: place(), rows: [] };
      found.push(...this.rows(line.slice(start.index + start[0].length, starts[i + 1]?.index)));
    });
    return found;
  }

  /** Ends the open key, and returns it when enough of it was shown. */
  end(): (ShownPrivateKey & Place)[] {
    if (!this.open) return [];
    const { place, rows } = this.open;
    this.open = null;
    const text = rows.join("");
    if (text.length < KEY_TEXT_MIN || PLACEHOLDER_ROWS.test(text)) return [];
    // The id is of all the rows: the first one is the same in every OpenSSH key without a passphrase.
    const key = { kind: "private_key", label: "private key", severity: "Medium" as const };
    return [{ ...key, mitre: [PRIVATE_KEY], id: digest(text), ...place }];
  }

  /** Reads text that belongs to the open key, up to what is not key text. */
  private rows(text: string): (ShownPrivateKey & Place)[] {
    if (!this.open || !text) return [];
    const { rows } = this.open;
    const endAt = text.search(KEY_END);
    if (endAt >= 0) {
      // Only here can blanks stand between the rows: with no END mark a sentence would read as a key.
      const pieces = text.slice(0, endAt).split(WRITTEN_BREAK_OR_BLANK);
      rows.push(...pieces.filter((p) => KEY_ROW.test(p)).slice(0, KEY_ROWS_MAX - rows.length));
      return this.end();
    }
    for (const piece of text.split(WRITTEN_BREAK)) {
      const row = piece.trim();
      if (!row || (rows.length === 0 && KEY_HEADER.test(row))) continue;
      if (!KEY_ROW.test(row)) return this.end();
      rows.push(row);
      if (rows.length === KEY_ROWS_MAX) return this.end();
    }
    return [];
  }
}

/** A line end of the text, real or as rsyslog writes a control character. */
const LOG_LINE_BREAK = /\r?\n|#01[25]/;
/** Without one of these, no line can start a key. */
const KEY_START_HINT = /PRIVATE KEY|Private-Lines:/;
/** A BEGIN mark with more words after a blank: a search for key files, as `grep -r <mark> <path>`. */
const WORDS_AFTER_BEGIN = new RegExp(`(${KEY_BEGIN})[ \\t].*`);

// Without an END mark, a long path after the mark reads as a key row. Rows of a key that are joined by
// blanks are read only with their END mark anyway.
const withoutSearchPath = (line: string): string =>
  KEY_END.test(line) ? line : line.replace(WORDS_AFTER_BEGIN, "$1");

// A key file printed to a log is one row per line, and no row then holds the key (#4276). A message that
// is nothing but the first line of a key says that the key follows. A search or a sentence has more words.
const ONLY_KEY_START = new RegExp(`^(?:${KEY_BEGIN}|${PUTTY_KEY_BEGIN})$`);

/**
 * The private keys one logged message or command shows, each once. `keys` is empty when the whole text
 * is only the first line of a key: there is no key text to tell it from another.
 */
export function privateKeySignal(text: string): { keys: string[]; mitre: string[] } | null {
  if (!KEY_START_HINT.test(text)) return null;
  if (ONLY_KEY_START.test(text.trim())) return { keys: [], mitre: [PRIVATE_KEY] };
  const scan = new PrivateKeyTextScan<object>();
  const place = (): object => ({});
  const found = text.split(LOG_LINE_BREAK).flatMap((line) => scan.read(withoutSearchPath(line), place));
  // A source can cut the END line away, so the last open key is ended here.
  found.push(...scan.end());
  if (!found.length) return null;
  const keys = [...new Set(found.map((key) => key.id.slice(0, 16)))].sort();
  return { keys, mitre: [PRIVATE_KEY] };
}
