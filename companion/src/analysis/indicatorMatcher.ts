// Match every list value against one row, in one pass over the row's text (#4385). Names, hashes,
// files and URLs go into one Aho-Corasick automaton; addresses and ranges are looked up from the
// row's address tokens. The cost per row does not grow with the list.

import type { ForensicEvent } from "./stateTypes.js";
import type { IndicatorType, IndicatorValue } from "./indicatorList.js";
import { CidrIndex, addressTokens, parseCidr } from "./indicatorAddresses.js";
import { refangIocValue } from "./iocValue.js";

export interface RowHit {
  index: number;
  /** The row names only a subdomain of the listed domain. */
  subdomain: boolean;
}

export type RowMatcher = (event: ForensicEvent) => RowHit[];

// Companion's own bookkeeping, not evidence: an import file's name or hash, or the address of the
// Velociraptor server, must not make every row match. Skipped by place, not by name: an evidence
// field that happens to be called `sources` or `id` deeper down is still read.
const SKIPPED_FIELDS: ReadonlySet<string> = new Set([
  "id",
  "relatedFindingIds",
  "sourceScreenshots",
  "sources",
  "importBatchId",
  "veloUrl",
  "provenance",
  "sourceRecords", // record references built from the import file's hash
  // The envelope's pointers into the import file and Companion's own words about its mapping.
  "canonical.evidence",
  "canonical.producer",
  "canonical.fieldProvenance",
  "canonical.fieldProvenanceDefaults",
]);
const MAX_DEPTH = 12;

function collect(value: unknown, path: string, depth: number, out: string[]): void {
  if (typeof value === "string") {
    out.push(value);
  } else if (value && typeof value === "object" && depth < MAX_DEPTH) {
    for (const [key, child] of Object.entries(value)) {
      const at = path ? `${path}.${key}` : key;
      if (SKIPPED_FIELDS.has(at)) continue;
      collect(child, at, depth + 1, out);
    }
  }
}

const DEFANG_HINT_RE = /\[|\(\s*(?:\.|dot)|\{\s*(?:\.|dot)|hxxp/;
/** One spelling for both sides: lower case, one forward slash for any run of backslashes. */
const fold = (text: string): string => text.toLowerCase().replace(/\\+/g, "/");

export function rowText(event: ForensicEvent): string {
  const parts: string[] = [];
  collect(event, "", 0, parts);
  const text = parts.join("\n").toLowerCase();
  return fold(DEFANG_HINT_RE.test(text) ? refangIocValue("domain", text) : text);
}

const isWord = (ch: string): boolean => ch !== "" && /[a-z0-9_-]/.test(ch);
/** A dot that carries the name on: `evil.example.attacker`, not a full stop. */
const continues = (text: string, at: number): boolean =>
  text[at] === "." && /[a-z0-9]/.test(text[at + 1] ?? "");

type Bound = (text: string, start: number, end: number) => "no" | "yes" | "subdomain";

const domainBound: Bound = (text, start, end) => {
  const before = text[start - 1] ?? "";
  if (isWord(before) || isWord(text[end] ?? "") || continues(text, end)) return "no";
  return before === "." ? "subdomain" : "yes";
};

const hashBound: Bound = (text, start, end) =>
  /[0-9a-f]/.test(text[start - 1] ?? "") || /[0-9a-f]/.test(text[end] ?? "") ? "no" : "yes";

const fileBound: Bound = (text, start, end) => {
  const before = text[start - 1] ?? "";
  if (before !== "" && !/[\s/"'=([{<>,;:|`]/.test(before)) return "no";
  return isWord(text[end] ?? "") || continues(text, end) ? "no" : "yes";
};

/**
 * A listed URL matches a complete URL only: at most a trailing slash may follow, then the end or a
 * delimiter. A longer path, a port, a query string or a fragment is another URL (the host line of the
 * same list value still covers it). Before it, a schemeless value may follow "://" but not a host
 * label.
 */
const URL_END = /\/?(?=$|[\s"'`<>()[\]{}|,;^]|[.:!?](?=$|[\s"'`<>()[\]{}|,;^]))/y;
const urlBound: Bound = (text, start, end) => {
  const before = text[start - 1] ?? "";
  if (/[a-z0-9_-]/.test(before) || (before === "." && /[a-z0-9]/.test(text[start - 2] ?? ""))) return "no";
  URL_END.lastIndex = end;
  return URL_END.test(text) ? "yes" : "no";
};

const either: Bound = (text, start, end) => {
  const asFile = fileBound(text, start, end);
  return asFile === "yes" ? asFile : domainBound(text, start, end);
};

function boundFor(value: IndicatorValue): Bound {
  if (value.ambiguous) return either;
  const bounds: Partial<Record<IndicatorType, Bound>> = {
    domain: domainBound,
    hash: hashBound,
    file: fileBound,
    url: urlBound,
  };
  return bounds[value.type] ?? fileBound;
}

interface Pattern {
  index: number;
  length: number;
  bound: Bound;
}

interface Node {
  next: Map<string, Node>;
  fail: Node | null;
  /** The nearest node on the fail chain that ends a pattern. */
  report: Node | null;
  patterns: Pattern[];
}

const node = (): Node => ({ next: new Map(), fail: null, report: null, patterns: [] });

function insert(root: Node, needle: string, pattern: Pattern): void {
  let at = root;
  for (const ch of needle) {
    let child = at.next.get(ch);
    if (!child) at.next.set(ch, (child = node()));
    at = child;
  }
  at.patterns.push(pattern);
}

function step(root: Node, from: Node, ch: string): Node {
  let at: Node | null = from;
  while (at) {
    const child: Node | undefined = at.next.get(ch);
    if (child) return child;
    at = at.fail;
  }
  return root;
}

function link(root: Node): void {
  const queue: Node[] = [];
  for (const child of root.next.values()) {
    child.fail = root;
    queue.push(child);
  }
  for (let head = 0; head < queue.length; head++) {
    const current = queue[head];
    for (const [ch, child] of current.next) {
      child.fail = step(root, current.fail!, ch);
      child.report = child.fail.patterns.length ? child.fail : child.fail.report;
      queue.push(child);
    }
  }
}

type Hit = (index: number, subdomain: boolean) => void;

function search(root: Node, text: string, hit: Hit): void {
  let at = root;
  // Code points, as `insert` walks them; positions stay UTF-16 so they index the text.
  let position = 0;
  for (const ch of text) {
    position += ch.length;
    at = step(root, at, ch);
    for (let n: Node | null = at.patterns.length ? at : at.report; n; n = n.report)
      for (const p of n.patterns) {
        const verdict = p.bound(text, position - p.length, position);
        if (verdict !== "no") hit(p.index, verdict === "subdomain");
      }
  }
}

function needleOf(value: IndicatorValue): string {
  const folded = fold(value.value);
  return value.type === "url" ? folded.replace(/(?<=[^/])\/$/, "") : folded;
}

export function compileMatcher(values: readonly IndicatorValue[]): RowMatcher {
  const root = node();
  const blocks = new CidrIndex();
  let literals = 0;
  values.forEach((value, index) => {
    if (value.type === "ip" || value.type === "range") {
      const cidr = parseCidr(value.value);
      if (cidr) blocks.add(cidr, index);
      return;
    }
    const needle = needleOf(value);
    insert(root, needle, { index, length: needle.length, bound: boundFor(value) });
    literals++;
  });
  link(root);
  return (event) => {
    const text = rowText(event);
    const hits = new Map<number, boolean>();
    // An exact match anywhere in the row outranks a subdomain one.
    const hit: Hit = (index, subdomain) => void hits.set(index, subdomain && (hits.get(index) ?? true));
    if (literals) search(root, text, hit);
    if (!blocks.empty) for (const token of addressTokens(text)) blocks.match(token, (i) => hit(i, false));
    return [...hits].map(([index, subdomain]) => ({ index, subdomain }));
  };
}
