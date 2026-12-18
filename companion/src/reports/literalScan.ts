// Which of many literal values occur in one large output, in a single walk over it (#3847).
//
// The export check asks a multi-MB report about thousands of case values at once. One
// `includes` or one RegExp per value is a full scan each, and it ran synchronously on the server.
// Here every value is bucketed by its leading characters, the output is walked once, and a
// position is only looked at when its first few characters could begin some value.

export interface LiteralScanOptions {
  /** How many leading characters key a value's bucket. Longer keys split values that share a long
   *  prefix (thousands of URLs all start `https://www.`). */
  keyMax: number;
  /** An extra condition on one occurrence `[start, end)`. Every occurrence is tried, not only the
   *  first, so a value found in a rejected position and later in an accepted one is still found. */
  accept?: (start: number, end: number) => boolean;
}

// A cheap pre-filter: a hash of a position's first few characters, looked up in a bitmap built
// from the values' own first characters. A collision only costs a bucket lookup, never a verdict.
const PREFILTER_LEN = 3;
const PREFILTER_BITS = 20;
const PREFILTER_MASK = (1 << PREFILTER_BITS) - 1;

function prefixHash(s: string, at: number, len: number): number {
  let h = 0;
  for (let k = 0; k < len; k++) h = (Math.imul(h, 31) + s.charCodeAt(at + k)) | 0;
  return h & PREFILTER_MASK;
}

// A value shorter than `keyMax` is keyed by its whole self, so buckets are grouped by key length:
// one short value must not shrink every key and send every candidate position to a full bucket.
// Inside a bucket the values are grouped again by their own length, so a position whose key
// matches thousands of values (URLs sharing a long prefix) costs one lookup per distinct length,
// not one comparison per value.
type Bucket = Map<number, Set<string>>;

function buckets(values: readonly string[], keyMax: number): Map<number, Map<string, Bucket>> {
  const byKeyLen = new Map<number, Map<string, Bucket>>();
  for (const v of values) {
    const key = v.slice(0, keyMax);
    const group = byKeyLen.get(key.length) ?? new Map<string, Bucket>();
    byKeyLen.set(key.length, group);
    const bucket = group.get(key) ?? new Map<number, Set<string>>();
    group.set(key, bucket);
    const sameLen = bucket.get(v.length) ?? new Set<string>();
    bucket.set(v.length, sameLen);
    sameLen.add(v);
  }
  return byKeyLen;
}

interface Scan {
  byKeyLen: Map<number, Map<string, Bucket>>;
  filter: Uint8Array;
  filterLen: number;
  found: Set<string>;
}

function checkAt(output: string, pos: number, scan: Scan, accept: LiteralScanOptions["accept"]): void {
  if (!scan.filter[prefixHash(output, pos, scan.filterLen)]) return;
  for (const [keyLen, group] of scan.byKeyLen) {
    const bucket = group.get(output.slice(pos, pos + keyLen));
    if (!bucket) continue;
    for (const [len, sameLen] of bucket) {
      if (pos + len > output.length) continue;
      const v = output.slice(pos, pos + len);
      if (!sameLen.has(v) || scan.found.has(v)) continue;
      if (!accept || accept(pos, pos + len)) scan.found.add(v);
    }
  }
}

/**
 * The subset of `values` that occur in `output` (subject to `accept`). Equivalent to testing
 * `output.includes(v)` — or every occurrence against `accept` — per value, in one walk. An empty
 * value is never reported; no caller asks about one.
 */
export function literalsPresent(
  values: Iterable<string>,
  output: string,
  opts: LiteralScanOptions,
): Set<string> {
  const unique = [...new Set(values)].filter((v) => v.length > 0);
  const found = new Set<string>();
  if (unique.length === 0) return found;
  // A loop, not `Math.min(...)`: a spread of tens of thousands of values can overflow the stack.
  let minLen = Infinity;
  for (const v of unique) minLen = Math.min(minLen, v.length);
  const filterLen = Math.min(PREFILTER_LEN, minLen);
  const filter = new Uint8Array(1 << PREFILTER_BITS);
  for (const v of unique) filter[prefixHash(v, 0, filterLen)] = 1;
  const scan: Scan = { byKeyLen: buckets(unique, opts.keyMax), filter, filterLen, found };
  const last = output.length - minLen;
  // When every value opens with one character (`<` for a tag fragment), jump between those
  // characters natively instead of stepping through each position.
  const first = unique[0][0];
  const sameFirst = unique.every((v) => v[0] === first);
  const next = sameFirst ? (from: number) => output.indexOf(first, from) : (from: number) => from;
  for (let pos = next(0); pos !== -1 && pos <= last; pos = next(pos + 1)) {
    checkAt(output, pos, scan, opts.accept);
    if (found.size === unique.length) break;
  }
  return found;
}
