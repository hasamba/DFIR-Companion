// Functions that were rewritten so that their time grows with the input. Each is compared with the
// pattern or the pairwise walk it replaced, on generated input built where the two can differ.
import { describe, expect, it } from "vitest";
import { extractAccounts, learnableAccounts } from "../../src/analysis/accountExtract.js";
import { withAgwNote } from "../../src/analysis/agwJoinMerge.js";
import { preservedSpans } from "../../src/analysis/anonUsernames.js";
import {
  corroboratingKeys,
  unionWithinWindow,
  type WindowRow,
} from "../../src/analysis/correlatePathWindow.js";
import { DSU } from "../../src/analysis/correlateUnion.js";
import { keptUrls } from "../../src/analysis/redactPaths.js";

function random(seed: number): (n: number) => number {
  return (n) => {
    seed = (seed * 48_271) % 2_147_483_647;
    return seed % n;
  };
}

function* strings(pieces: readonly string[], most = 14, count = 30_000): Generator<string> {
  const next = random(11);
  for (let i = 0; i < count; i++)
    yield Array.from({ length: next(most + 1) }, () => pieces[next(pieces.length)]).join("");
}

const SCHEMES = ["http", "file", "x", "_", "9", "+", ".", "-", "://", ":", "/", "a", "ANON_IP_1"];
const ENDS = [" ", '"', "(", ")", "<", "é", "\n"];

describe("functions rewritten to run in step with their input", () => {
  it("accounts written user@domain", () => {
    const old = /([A-Za-z0-9._-]{2,}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g;
    const pieces = ["a", "al", "@", ".", "-", "_", "ex", "acme.example", " ", ",", "é"];
    let hits = 0;
    for (const s of strings(pieces)) {
      const was = [...new Set([...s.matchAll(old)].map((m) => m[1]))];
      hits += was.length ? 1 : 0;
      // No backslash in these strings, so the UPN reading is the only one.
      expect({ s, out: learnableAccounts(s) }).toEqual({ s, out: was });
      expect({ s, out: extractAccounts(s) }).toEqual({ s, out: was });
    }
    expect(hits).toBeGreaterThan(500);
  });

  it("the gateway verdict note", () => {
    const old = /\s*\[waf verdict: [^\]]*\]/g;
    const pieces = ["[waf verdict: ", "]", "a", "[", " ", "  ", "\n", "\t"];
    for (const s of strings(pieces))
      expect({ s, out: withAgwNote(s, "blocked") }).toEqual({
        s,
        out: withAgwNote(s.replace(old, ""), "blocked"),
      });
  });

  it("the spans of URLs and host names", () => {
    const url = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>()]+/gi;
    const host = /(?<![\p{L}\p{N}_.-])(?:[A-Za-z0-9-]+\.)+[A-Za-z][A-Za-z0-9-]{1,62}(?![\p{L}\p{N}_-])/gu;
    let hits = 0;
    for (const s of strings([...SCHEMES, ...ENDS, "evil.example"])) {
      const was = [url, host].flatMap((re) =>
        [...s.matchAll(re)]
          .filter((m) => !/ANON_[A-Z]+_\d+/.test(m[0]))
          .map((m) => [m.index, m.index + m[0].length]),
      );
      hits += was.length ? 1 : 0;
      expect({ s, out: preservedSpans(s) }).toEqual({ s, out: was });
    }
    expect(hits).toBeGreaterThan(1_000);
  });

  it("the URLs path redaction leaves alone", () => {
    const url = /\b(?!file:)[a-z][a-z0-9+.-]*:\/\/[^\s'"<>]+/gi;
    let hits = 0;
    for (const s of strings([...SCHEMES, ...ENDS, "/home/alice/x", "C:\\a", "file:"])) {
      const was = [...s.matchAll(url)].map((m) => [m.index, m[0]]);
      hits += was.length ? 1 : 0;
      expect({ s, out: keptUrls(s) }).toEqual({ s, out: was });
    }
    expect(hits).toBeGreaterThan(1_000);
  });

  it("the rows of one path inside a time window", () => {
    const next = random(23);
    let unions = 0;
    for (let round = 0; round < 3_000; round++) {
      const facts = Array.from({ length: 2 + next(30) }, () => ({
        ...(next(3) ? {} : { exec: `e${next(3)}` }),
        ...(next(3) ? {} : { record: `r${next(2)}` }),
      }));
      let t = 0;
      const rows: WindowRow[] = facts.map((_, i) => ({
        i,
        structured: next(3) > 0,
        t: (t += next(4) ? next(3) : 10),
        sources: ["", "A", "B", "A\u0001B"][next(1 + next(4))],
      }));
      const klass = facts.map(() => (next(8) ? "host" : "lab"));
      const run = (walk: (union: (a: number, b: number) => void, dsu: DSU) => void) => {
        const dsu = new DSU(facts);
        // A few rows are already one group when the walk begins, as after the earlier steps. As in
        // correlate.ts, rows of two classes are never joined.
        const join = (x: number, y: number) => void (klass[x] === klass[y] && dsu.union(x, y));
        const early = random(round + 1);
        for (let n = 0; n < 3; n++) join(early(facts.length), early(facts.length));
        walk(join, dsu);
        return facts.map((_, i) => dsu.find(i));
      };
      const before = run((union) => {
        for (let k = 1; k < rows.length; k++)
          for (let j = k - 1; j >= 0; j--) {
            const [a, b] = [rows[j], rows[k]];
            if (b.t - a.t > 5) break;
            if (!a.structured && !b.structured) continue;
            if (!corroboratingKeys(a.sources, b.sources)) continue;
            union(a.i, b.i);
          }
      });
      const after = run((union, dsu) => unionWithinWindow(rows, 5, union, (i) => dsu.find(i)));
      expect({ round, after }).toEqual({ round, after: before });
      unions += before.filter((root, i) => root !== i).length;
    }
    expect(unions).toBeGreaterThan(5_000);
  });
});
