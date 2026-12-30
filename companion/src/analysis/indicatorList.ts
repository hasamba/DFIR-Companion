// The pasted indicator list (#4385): what each line holds, and the lines that hold nothing readable.
// Pure. A list over a limit is refused with a reason, never cut in silence.

import { TEXT_FILE_EXT_RE, hasPlausibleTld } from "./textDomains.js";
import { refangIocValue } from "./iocValue.js";
import { parseCidr } from "./indicatorAddresses.js";

export type IndicatorType = "ip" | "range" | "domain" | "hash" | "file" | "url";

export interface IndicatorValue {
  raw: string;
  value: string;
  type: IndicatorType;
  line: number;
  /** A name such as `setup.zip` that is as much a domain as a file; matched as either. */
  ambiguous?: boolean;
}

export interface UnreadLine {
  line: number;
  text: string;
  reason: string;
}

export interface ParsedIndicatorList {
  values: IndicatorValue[];
  unread: UnreadLine[];
  unreadTotal: number;
}

export const MAX_LIST_BYTES = 1024 * 1024;
export const MAX_LIST_VALUES = 5_000;
export const MAX_VALUE_CHARS = 512;
export const UNREAD_SHOWN = 100;

export class IndicatorListRefused extends Error {}

type Classified = Omit<IndicatorValue, "raw" | "line">;

const HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i;
const DOMAIN_RE = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/i;
const URL_RE = /^[a-z][a-z0-9+.-]{1,20}:\/\/\S+$/i;
const CELL_SPLIT_RE = /[,;|\t]/;

const refang = (text: string): string => refangIocValue("domain", text);

/** Surrounding quotes, angle brackets and sentence punctuation are not part of a value. */
function strip(token: string): string {
  let from = 0;
  let to = token.length;
  while (from < to && `"'<`.includes(token[from])) from++;
  while (to > from && `"'>,;.`.includes(token[to - 1])) to--;
  return token.slice(from, to).trim();
}

// Any alphabetic last label: the analyst typed this list, so the TLD table that keeps a text
// scraper from reading code names as domains is not wanted here (`.test`, `.example`, new TLDs).
const isDomain = (value: string): boolean => value.length <= 253 && DOMAIN_RE.test(value);

function classifyAddress(value: string): Classified | null {
  const bare = value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value;
  const cidr = parseCidr(bare);
  if (!cidr) return null;
  return { value: bare, type: bare.includes("/") ? "range" : "ip" };
}

function classifyName(value: string): Classified | null {
  const separator = /[\\/]/.test(value);
  if (separator) {
    const host = value.split("/")[0];
    // `evil.example/login`: a URL typed without its scheme, not a folder.
    const schemeless = !value.includes("\\") && isDomain(host) && !TEXT_FILE_EXT_RE.test(host);
    return { value, type: schemeless ? "url" : "file" };
  }
  if (TEXT_FILE_EXT_RE.test(value))
    return {
      value,
      type: "file",
      ...(isDomain(value) && (hasPlausibleTld(value) || /\.zip$/i.test(value)) ? { ambiguous: true } : {}),
    };
  return isDomain(value) ? { value, type: "domain" } : null;
}

/** One token or one whole line. Null when it is no indicator. */
function classify(text: string): Classified | null {
  const value = strip(text);
  if (!value) return null;
  if (URL_RE.test(value)) return { value, type: "url" };
  const address = classifyAddress(value);
  if (address) return address;
  if (HASH_RE.test(value)) return { value, type: "hash" };
  if (CELL_SPLIT_RE.test(value)) return null;
  return classifyName(value);
}

const STRONG: ReadonlySet<IndicatorType> = new Set(["ip", "range", "hash", "url"]);

/** The whole line, else its CSV cells, else its words that are plainly an indicator. */
function lineValues(line: string): Classified[] {
  const words = line.split(/\s+/);
  const whole = classify(line);
  // A line with spaces is one file or path name only when no word in it is an address, hash or URL.
  const sentence = words.length > 1 && words.some((w) => STRONG.has(classify(w)?.type ?? "domain"));
  if (whole && !sentence) return [whole];
  const cells = CELL_SPLIT_RE.test(line) ? line.split(CELL_SPLIT_RE) : [];
  const fromCells = cells.map((c) => classify(c.trim())).filter((v): v is Classified => v !== null);
  if (fromCells.length) return fromCells;
  return words
    .map((w) => classify(w))
    .filter((v): v is Classified => v !== null && (STRONG.has(v.type) || v.type === "domain"));
}

/** The host of a URL value, as a second value of its own. */
function urlHost(url: string): Classified | null {
  const afterScheme = url.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const authority = afterScheme.split(/[/?#]/)[0];
  const noUser = authority.slice(authority.lastIndexOf("@") + 1);
  const host = noUser.startsWith("[")
    ? noUser.slice(1, noUser.indexOf("]"))
    : noUser.replace(/:\d{1,5}$/, "");
  return classifyAddress(host) ?? (isDomain(host) ? { value: host, type: "domain" } : null);
}

interface Draft {
  values: IndicatorValue[];
  seen: Set<string>;
  unread: UnreadLine[];
  unreadTotal: number;
}

function addUnread(draft: Draft, line: number, text: string, reason: string): void {
  draft.unreadTotal++;
  if (draft.unread.length < UNREAD_SHOWN) draft.unread.push({ line, text: text.slice(0, 200), reason });
}

function addValue(draft: Draft, found: Classified, raw: string, line: number): void {
  const key = `${found.type}\n${found.value.toLowerCase()}`;
  if (draft.seen.has(key)) return;
  if (draft.values.length >= MAX_LIST_VALUES)
    throw new IndicatorListRefused(
      `The list holds more than ${MAX_LIST_VALUES} values. Split it and check each part.`,
    );
  draft.seen.add(key);
  draft.values.push({ ...found, raw, line });
}

function readLine(draft: Draft, rawLine: string, line: number): void {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith("#")) return;
  if (trimmed.length > 4 * MAX_VALUE_CHARS)
    return addUnread(draft, line, trimmed, `The line is longer than ${4 * MAX_VALUE_CHARS} characters.`);
  const found = lineValues(refang(trimmed));
  if (!found.length) return addUnread(draft, line, trimmed, "No indicator was recognised.");
  for (const item of found) {
    if (item.value.length > MAX_VALUE_CHARS) {
      addUnread(draft, line, trimmed, `A value is longer than ${MAX_VALUE_CHARS} characters.`);
      continue;
    }
    if (item.type === "range" && item.value.endsWith("/0")) {
      addUnread(draft, line, trimmed, "A /0 range holds every address.");
      continue;
    }
    addValue(draft, item, trimmed.slice(0, MAX_VALUE_CHARS), line);
    const host = item.type === "url" ? urlHost(item.value) : null;
    if (host) addValue(draft, host, trimmed.slice(0, MAX_VALUE_CHARS), line);
  }
}

export function parseIndicatorList(text: string): ParsedIndicatorList {
  if (Buffer.byteLength(text, "utf8") > MAX_LIST_BYTES)
    throw new IndicatorListRefused("The list is larger than 1 MB. Split it and check each part.");
  const draft: Draft = { values: [], seen: new Set(), unread: [], unreadTotal: 0 };
  text.split(/\r\n|\r|\n/).forEach((line, i) => readLine(draft, line, i + 1));
  return { values: draft.values, unread: draft.unread, unreadTotal: draft.unreadTotal };
}
