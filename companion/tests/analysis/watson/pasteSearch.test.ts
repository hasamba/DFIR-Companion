import { describe, expect, it } from "vitest";
import { expectLinearScan } from "../../helpers/growth.js";
import { fakePfxDer, wrap } from "../../helpers/printedSecretSamples.js";
import {
  BLOB,
  FORMS,
  KEY_HEADERS,
  leak,
  masked,
  PASSWORD,
  pemKey,
  puttyKey,
  shownKeyLines,
  shownRows,
  words,
} from "../cutMaskingFixtures.js";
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

// #4222: a hit inside a key showed one to three of its lines, with no BEGIN line to know them by.
describe("a search hit inside a pasted key (#4222)", () => {
  const PH = "[REDACTED_SECRET]";
  const NEXT = "2026-12-25 10:00:00 user logged on";
  const HASH = "0a1b2c3d".repeat(8);
  const SHAPES = [
    ...Object.entries(KEY_HEADERS),
    ["OPENSSH PRIVATE KEY", []] as const,
    ["RSA PRIVATE KEY", []] as const,
  ];

  describe.each(SHAPES)("%s, header lines: %j", (what, headers) => {
    const whole = pemKey(what, 25, headers);
    it.each([
      ["whole", whole],
      ["cut", whole.slice(0, -1)],
    ])("%s: a hit on any line shows no key line, and the rows around the key stay", (_n, key) => {
      const lines = ["log start", ...key, NEXT, HASH, "log end"];
      for (const newline of ["\n", "\r\n"]) {
        const text = lines.join(newline);
        for (const [i, line] of lines.entries()) {
          if (!line) continue;
          const { excerpt, emittedMatchLines } = searchPaste(text, [line]);
          expect(shownKeyLines(masked(excerpt), key), `line ${i + 1}`).toEqual([]);
          expect(emittedMatchLines).toContain(i + 1);
        }
        const next = lines.indexOf(NEXT) + 1;
        const tail = `\n${next}: ${NEXT}\n${next + 1}: ${HASH}`;
        expect(`\n${searchPaste(text, ["logged on"]).excerpt}`).toContain(tail);
        expect(searchPaste(text, [HASH]).excerpt).toBe(`${tail.slice(1)}\n${next + 2}: log end`);
      }
    });
  });

  it("keeps the number of each hidden row", () => {
    const key = pemKey();
    expect(searchPaste(key.join("\n"), [key[10]]).excerpt).toBe(`10: ${PH}\n11: ${PH}\n12: ${PH}`);
    expect(searchPaste(key.join("\n"), ["END RSA"]).excerpt).toBe(`50: ${PH}\n51: ${key[50]}`);
  });

  it("finds a BEGIN line that has a log prefix, and one in a row that was clipped away from it", () => {
    const [begin, ...body] = pemKey();
    const prefixed = [`Dec 25 10:00:00 web01 app: ${begin}`, ...body].join("\n");
    expect(searchPaste(prefixed, [body[9]]).excerpt).toBe(`10: ${PH}\n11: ${PH}\n12: ${PH}`);
    const clipped = [`needle ${words(5000)} ${begin}`, ...body].join("\n");
    expect(shownKeyLines(masked(searchPaste(clipped, ["needle"]).excerpt), body)).toEqual([]);
  });

  it("hides a hit in the second key when only the BEGIN line of the first is shown", () => {
    const [first, second] = [pemKey("RSA PRIVATE KEY", 5), pemKey("OPENSSH PRIVATE KEY", 20)];
    const { excerpt } = searchPaste([...first, ...second].join("\n"), ["BEGIN RSA", second[15]]);
    expect(excerpt).toBe(`1: ${first[0]}\n2: ${first[1]}\n22: ${PH}\n23: ${PH}\n24: ${PH}`);
  });

  it("leaves base64 rows with no BEGIN line above them", () => {
    const [, ...body] = pemKey();
    const at = [body[4], body[5], body[6]].map((l, i) => `${i + 5}: ${l}`).join("\n");
    expect(searchPaste(body.join("\n"), [body[5]]).excerpt).toBe(at);
    const cert = [`${"-".repeat(5)}BEGIN CERTIFICATE${"-".repeat(5)}`, ...body].join("\n");
    expect(searchPaste(cert, [body[5]]).excerpt).toContain(body[5]);
  });

  it("reads one very long base64 row, and a row after a long run of spaces", () => {
    const long = `${"-".repeat(5)}BEGIN PRIVATE KEY${"-".repeat(5)}\n${"QUJD".repeat(5_000_000)}`;
    expect(searchPaste(long, ["qujd"]).matchedLines).toBe(1);
    const spaces = (n: number): string => `${" ".repeat(n)}x\n${"QUJD".repeat(16)}\n`.repeat(20);
    expectLinearScan("space rows", (n) => searchPaste(spaces(n), ["qujd"]), 1000);
  });

  it("stays linear when every row of a long base64 text is a hit", () => {
    const [, ...body] = pemKey("RSA PRIVATE KEY", 20);
    const text = (n: number): string => `${body.slice(0, -1).join("\n")}\n`.repeat(n);
    expectLinearScan("base64 rows", (n) => searchPaste(text(n), ["a", "b", "c"]), 200);
  });
});

// #4236: a PuTTY key file has no BEGIN line; the row that counts its private rows is the start.
describe("a pasted PuTTY key", () => {
  const PH = "[REDACTED_SECRET]";
  const NEXT = "2026-12-25 10:00:00 user logged on";

  it("the first lines of the paste show no private row", () => {
    const { lines, privateRows } = puttyKey();
    const head = pasteHead([...lines, NEXT].join("\n"));
    expect(shownRows(head, privateRows)).not.toEqual([]);
    expect(shownRows(masked(head), privateRows)).toEqual([]);
    expect(masked(head)).toContain(`\n${lines.length + 1}: ${NEXT}`);
  });

  it.each([true, false])("a hit on any line shows no private row (with its MAC: %s)", (mac) => {
    const { lines, publicRows, privateRows } = puttyKey({ mac });
    const rows = ["log start", ...lines, NEXT, "log end"];
    for (const newline of ["\n", "\r\n"]) {
      const text = rows.join(newline);
      for (const [i, row] of rows.entries()) {
        const { excerpt, emittedMatchLines } = searchPaste(text, [row]);
        expect(shownRows(masked(excerpt), privateRows), `line ${i + 1}`).toEqual([]);
        expect(emittedMatchLines).toContain(i + 1);
        if (publicRows.includes(row)) expect(excerpt).toContain(`${i + 1}: ${row}`);
      }
      const next = rows.indexOf(NEXT) + 1;
      expect(searchPaste(text, ["logged on"]).excerpt).toContain(`${next}: ${NEXT}\n${next + 1}: log end`);
    }
  });

  it("keeps the number of each hidden row", () => {
    const { lines, privateRows } = puttyKey();
    const n = lines.indexOf(privateRows[4]) + 1;
    const { excerpt } = searchPaste(lines.join("\n"), [privateRows[4]]);
    expect(excerpt).toBe(`${n - 1}: ${PH}\n${n}: ${PH}\n${n + 1}: ${PH}`);
  });
});
