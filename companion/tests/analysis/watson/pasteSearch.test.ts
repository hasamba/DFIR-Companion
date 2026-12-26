import { describe, expect, it } from "vitest";
import { expectLinearScan } from "../../helpers/growth.js";
import { fakePfxDer, wrap } from "../../helpers/printedSecretSamples.js";
import { BLOB, FORMS, leak, masked, PASSWORD, pemKey, words } from "../cutMaskingFixtures.js";
import {
  pasteHead,
  searchPaste,
  WATSON_PASTE_MAX_BYTES,
} from "../../../src/analysis/ai/watson/pasteSearch.js";

describe("searchPaste", () => {
  it("never returns more than maxLines and reports truncation", () => {
    const big = Array.from({ length: 500_000 }, (_, i) => `row ${i} upd.exe`).join("\n");
    const r = searchPaste(big, ["upd.exe"]);
    expect(r.excerpt.split("\n").length).toBeLessThanOrEqual(200);
    expect(r.truncated).toBe(true);
    expect(r.matchedLines).toBe(500_000);
  });
  it("treats regex metacharacters literally", () => {
    expect(searchPaste("a.b\naxb", ["a.b"]).matchedLines).toBe(1);
  });
  it("prefixes line numbers and includes one line of context", () => {
    expect(searchPaste("x\nHIT\ny", ["hit"]).excerpt).toBe("1: x\n2: HIT\n3: y");
  });
  it("does not duplicate overlapping context", () => {
    const r = searchPaste("a\nhit\nhit\nb\nc", ["hit"]);
    expect(r.excerpt).toBe("1: a\n2: hit\n3: hit\n4: b");
    expect(r.truncated).toBe(false);
  });
  it("matches any of several terms and honors context 0", () => {
    const r = searchPaste("a\nfoo\nb\nBAR\nc", ["foo", "bar"], { context: 0 });
    expect(r.excerpt).toBe("2: foo\n4: BAR");
    expect(r.matchedLines).toBe(2);
  });
  it("returns empty for no terms or no match", () => {
    expect(searchPaste("abc", [])).toEqual({
      excerpt: "",
      matchedLines: 0,
      truncated: false,
      emittedMatchLines: [],
    });
    expect(searchPaste("abc", ["zzz"]).matchedLines).toBe(0);
  });
  it("caps the excerpt at 24000 chars", () => {
    const text = Array.from({ length: 100 }, () => `hit ${"x".repeat(1000)}`).join("\n");
    const r = searchPaste(text, ["hit"], { maxLines: 200 });
    expect(r.excerpt.length).toBeLessThanOrEqual(24000);
    expect(r.truncated).toBe(true);
    expect(r.matchedLines).toBe(100);
  });
  it("clips an over-long matching line and still returns later matches", () => {
    const text = `hit ${"x".repeat(30000)}\nhit one\nhit two`;
    const r = searchPaste(text, ["hit"], { context: 0 });
    const lines = r.excerpt.split("\n");
    expect(lines).toHaveLength(3);
    expect(lines[0]?.endsWith(" …[clipped]")).toBe(true);
    expect(lines[0]?.length).toBeLessThan(2100);
    expect(lines[1]).toBe("2: hit one");
    expect(lines[2]).toBe("3: hit two");
    expect(r.truncated).toBe(true);
  });
  it("centres the clip on the first match, so a match deep in a long line is visible", () => {
    const line = `${"a".repeat(5000)}NEEDLE${"b".repeat(5000)}`;
    const r = searchPaste(line, ["needle"], { context: 0 });
    expect(r.excerpt).toContain("NEEDLE");
    expect(r.excerpt.startsWith("1: …[clipped] ")).toBe(true);
    expect(r.excerpt.endsWith(" …[clipped]")).toBe(true);
    expect(r.excerpt.length).toBeLessThan(2100);
    expect(r.truncated).toBe(true);
  });
  it("strips carriage returns", () => {
    const r = searchPaste("x\r\nHIT\r\ny\r\n", ["hit"]);
    expect(r.excerpt).toBe("1: x\n2: HIT\n3: y");
  });
  it("adds no phantom line after a trailing newline", () => {
    expect(searchPaste("a\nhit\n", ["hit"]).excerpt).toBe("1: a\n2: hit");
  });
  it("matches nothing for a whitespace-only term and trims terms", () => {
    expect(searchPaste("a b\nc", ["  "]).matchedLines).toBe(0);
    expect(searchPaste("a b\nc", [" c "]).matchedLines).toBe(1);
  });
  it("supports context = 2", () => {
    const r = searchPaste("1\n2\n3\nhit\n5\n6\n7", ["hit"], { context: 2 });
    expect(r.excerpt).toBe("2: 2\n3: 3\n4: hit\n5: 5\n6: 6");
  });
});

describe("pasteHead", () => {
  it("returns numbered whole lines within maxChars", () => {
    expect(pasteHead("aaa\nbbb\nccc", 14)).toBe("1: aaa\n2: bbb");
    expect(pasteHead("short")).toBe("1: short");
  });
  it("strips CR and adds no phantom line", () => {
    expect(pasteHead("a\r\nb\r\n")).toBe("1: a\n2: b");
  });
  it("cuts a single over-long line", () => {
    expect(pasteHead("x".repeat(100), 10)).toBe(`1: ${"x".repeat(7)}`);
  });
  it("exports the 50 MB cap", () => {
    expect(WATSON_PASTE_MAX_BYTES).toBe(52_428_800);
  });
});

describe("searchPaste: emittedMatchLines (honest counts)", () => {
  it("emittedMatchLines excludes context lines and lines past the cap", () => {
    const r = searchPaste("a\nhit\nb\nc\nd\nhit\ne", ["hit"]);
    expect(r.excerpt).toBe("1: a\n2: hit\n3: b\n5: d\n6: hit\n7: e");
    expect(r.emittedMatchLines).toEqual([2, 6]);
    const capped = searchPaste("hit\nx\nhit\nx\nhit", ["hit"], { maxLines: 3 });
    expect(capped.matchedLines).toBe(3);
    expect(capped.emittedMatchLines).toEqual([1, 3]);
    expect(capped.truncated).toBe(true);
  });
  it("a clipped long matching line still counts as emitted; no match gives an empty list", () => {
    const r = searchPaste(`${"z".repeat(5000)} hit`, ["hit"]);
    expect(r.emittedMatchLines).toEqual([1]);
    expect(searchPaste("nothing", ["hit"]).emittedMatchLines).toEqual([]);
    expect(searchPaste("", ["hit"]).emittedMatchLines).toEqual([]);
  });
});

// #4211: the search cut a long line on both sides of the hit before masking ran, so a value whose key or
// flag fell outside the kept part went to the AI in clear.
describe("searchPaste: a cut never leaves part of a masked value (#4211)", () => {
  const search = (line: string, term = "needle"): string => searchPaste(line, [term], { context: 0 }).excerpt;
  const HALF = 1000;
  const LONG_BLOB = BLOB.replace(/=/g, "").repeat(5);

  for (const [name, text, value] of FORMS) {
    it(`${name}, across the left and the right edge`, () => {
      for (let gap = HALF - text.length - 40; gap <= HALF + 40; gap += 7) {
        const between = words(Math.max(gap, 0));
        for (const line of [
          `${words(3000)} ${text} ${between} needle ${words(3000)}`,
          `${words(3000)} needle ${between} ${text} ${words(3000)}`,
        ]) {
          const excerpt = search(line);
          expect(leak(masked(excerpt), value), `gap ${gap}`).toBe("");
          expect(excerpt).toContain("needle");
          expect(excerpt.startsWith("1: …[clipped] ")).toBe(true);
          expect(excerpt.endsWith(" …[clipped]")).toBe(true);
        }
      }
    });
  }

  it("a window that parts nothing is the plain cut, a whole value included", () => {
    const line = `${words(3000)} needle --password=${PASSWORD} ${words(3000)}`;
    const at = line.indexOf("needle") - HALF;
    expect(search(line)).toBe(`1: …[clipped] ${line.slice(at, at + 2 * HALF)} …[clipped]`);
  });

  it("shows the text around a search word that is inside the masked value", () => {
    const line = `start ${words(3000)} left-side --password=${PASSWORD} right-side ${words(3000)}`;
    // The value sits whole in the window here; a long block does not, so its cut is the masked one.
    expect(masked(search(line, "valueqx7"))).toContain("left-side --password=[REDACTED_SECRET] right-side");
    const long = `start ${words(3000)} left-side powershell -enc ${LONG_BLOB}ZmluaXNo right-side ${words(3000)}`;
    const out = search(long, "ZmluaXNo");
    expect(out).toContain("left-side powershell -enc [ENCODED_BLOCK] right-side");
    expect(out).not.toContain("start ");
  });

  it("is not drawn to a marker that holds the search word", () => {
    const line = `password=${PASSWORD} ${words(4000)} powershell -enc ${LONG_BLOB} the secret needle ${words(3000)}`;
    expect(search(line, "secret")).toContain("-enc [ENCODED_BLOCK] the secret needle");
  });

  it("does not show the end of a block that the masked region starts inside", () => {
    const blob = LONG_BLOB.repeat(10);
    const item = (note: string): string => `{"cmd":"powershell -enc ${blob}","note":"${note}"}`;
    const excerpt = search(`[${item("a")},${item("b")},${item("needle")},${item("c")}]`);
    expect(excerpt).toContain("needle");
    expect(leak(masked(excerpt), blob, 40)).toBe("");
  });

  it("marks only the sides that are still cut", () => {
    const excerpt = search(`start powershell -enc ${LONG_BLOB} needle end`);
    expect(excerpt).toBe("1: start powershell -enc [ENCODED_BLOCK] needle end");
  });

  it("stays linear on one very long line", () => {
    const line = (n: number): string => `${words(n)} --password=${PASSWORD} ${words(985)} needle ${words(n)}`;
    expectLinearScan("one long pasted line", (n) => search(line(n)), 300_000);
  });
});

// #4211: the row numbers stopped the masker at the first ":", so every line of a key went out in clear.
describe("a pasted key is hidden through its row numbers (#4211)", () => {
  const shownKeyLines = (out: string, key: readonly string[]): string[] =>
    key.filter((line) => line.length >= 40 && !line.startsWith("-") && out.includes(line));
  const log = (n: number): string[] =>
    Array.from({ length: n }, (_, i) => `2026-12-25 10:00:${i} user logged on`);

  it.each(["RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY"])(
    "a %s whose END line is past the limit of the first lines",
    (what) => {
      const key = pemKey(what, 120);
      for (const newline of ["\n", "\r\n"]) {
        const head = pasteHead(["log start", ...key].join(newline));
        expect(shownKeyLines(head, key).length).toBeGreaterThan(20);
        expect(shownKeyLines(masked(head), key)).toEqual([]);
        expect(masked(head)).toMatch(/^1: log start\n2: \[REDACTED_SECRET\]/);
      }
    },
  );

  it("a PGP key with its blank line", () => {
    const [begin, ...body] = pemKey("PGP PRIVATE KEY BLOCK", 120);
    expect(shownKeyLines(masked(pasteHead([begin, "", ...body].join("\n"))), body)).toEqual([]);
  });

  it("a key that was cut in the log itself keeps the next rows and their numbers", () => {
    const key = pemKey().slice(0, 6);
    for (const next of ["2026-12-25 10:00:00 user logged on", "authenticationfailure for user bob"]) {
      const text = [...key, next, ...log(2)].join("\n");
      expect(masked(pasteHead(text))).toMatch(
        new RegExp(`^1: \\[REDACTED_SECRET\\]\\n7: ${next}\\n8: 2026-12-25`),
      );
      const found = masked(searchPaste(text, ["begin rsa", "logged"]).excerpt);
      expect(shownKeyLines(found, key)).toEqual([]);
      expect(found).toContain(`\n7: ${next}\n8: 2026-12-25`);
    }
  });

  it("a search for the BEGIN line", () => {
    const key = pemKey();
    const { excerpt } = searchPaste([...log(3), ...key, ...log(3)].join("\n"), ["BEGIN RSA"]);
    expect(shownKeyLines(excerpt, key)).toHaveLength(1);
    expect(shownKeyLines(masked(excerpt), key)).toEqual([]);
  });

  it("a key file printed as wrapped base64", () => {
    const lines = wrap(fakePfxDer(), 64);
    const out = masked(pasteHead([...lines, ...log(2)].join("\n")));
    expect(shownKeyLines(out, lines)).toEqual([]);
    expect(out).toContain(`\n${lines.length + 1}: 2026-12-25 10:00:0 user logged on`);
  });
});
