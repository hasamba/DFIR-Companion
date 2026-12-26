import { describe, it, expect } from "vitest";
import { expectLinearScan } from "../helpers/growth.js";
import { onePassRegex } from "../../src/analysis/onePassRegex.js";

// Every text goes through the pattern as written and through the converted form (#4227).
const expectSame = (re: RegExp, texts: Record<string, boolean>) => {
  const converted = onePassRegex(re);
  expect(converted, String(re)).not.toBe(re);
  for (const [text, hit] of Object.entries(texts)) {
    expect(re.test(text), `written ${re} on ${JSON.stringify(text)}`).toBe(hit);
    expect(converted.test(text), `converted ${re} on ${JSON.stringify(text)}`).toBe(hit);
  }
};

describe("onePassRegex — same matches as the written pattern (#4227)", () => {
  it("converts two and three parts", () => {
    expectSame(/\balpha\b[^\n]*\bbeta\b/i, {
      "alpha beta": true,
      "ALPHA x alpha Beta": true,
      "beta alpha": false,
      "beta alpha x beta": true,
      "alphabet beta": false,
      alpha: false,
      "": false,
    });
    expectSame(/alpha[^\n]*beta[^\n]*gamma/, {
      "alpha beta gamma": true,
      "gamma beta alpha beta x gamma": true,
      "alpha gamma beta": false,
      "beta gamma alpha": false,
      "alpha BETA gamma": false,
    });
  });

  it("keeps each alternative's own parts together", () => {
    expectSame(/alpha[^\n]*beta|solo|gamma[^\n]*delta[^\n]*omega/, {
      "alpha beta": true,
      "a solo act": true,
      "gamma delta omega": true,
      "beta alpha": false,
      "gamma beta": false,
      "alpha delta omega": false,
      "omega delta gamma": false,
    });
  });

  it("reads `.*`, which ends at every line end and not only at a line feed", () => {
    expectSame(/alpha.*beta/, {
      "x alpha beta": true,
      "alpha\nbeta": false,
      "alpha\rbeta": false,
      "alpha\u2028beta": false,
      "alpha\rx alpha beta": true,
    });
  });

  it("stays on one line, and finds the match on a later line", () => {
    expectSame(/\balpha\b[^\n]*\bbeta\b/, {
      "alpha\nbeta": false,
      "alpha\r\nbeta": false,
      "alpha\rbeta": true,
      "alpha\u2028beta": true,
      "alpha\nx\nalpha beta\n": true,
      "alpha\r\nx alpha beta": true,
    });
  });

  it("still matches a part that itself reaches over a line end", () => {
    expectSame(/(?:\brm\b|>(?:\s*\n)?)[^\n]*\.bash_history\b/i, {
      "rm x >\n.bash_history": true,
      "rm x\n.bash_history": false,
      "rm x .bash_history": true,
    });
    expectSame(/\bnc\b[^\n]*\s-e\b[^\n]*\/bin\/sh/i, {
      "nc a -e x\n-e /bin/sh": true,
      "nc a -e /bin/sh": true,
      "nc a -e x\n/bin/sh": false,
    });
  });

  it("allows a lookbehind and does not read an escaped backslash as `\\s`", () => {
    expectSame(/(?<![\w.-])net[^\n]*add/, { "net x add": true, "my-net x add": false });
    expectSame(/\\services\\x[^\n]*start/, { "\\services\\x\nstart \\services\\x start": true });
  });
});

describe("onePassRegex — what it leaves alone and what it refuses (#4227)", () => {
  it("returns a pattern without an open run at the top level unchanged", () => {
    for (const re of [
      /alpha\s+beta/i,
      /alpha[^\n]{0,40}beta/,
      /alpha(?:[^\n]*beta|gamma)/,
      /alpha[.*]beta/,
      /alpha\.*beta/,
      /alpha[^\n;]*beta/,
    ])
      expect(onePassRegex(re), String(re)).toBe(re);
  });

  it("refuses a pattern whose meaning the conversion would change", () => {
    expect(() => onePassRegex(/(alpha)[^\n]*beta/)).toThrow(/group/);
    expect(() => onePassRegex(/(?<name>alpha)[^\n]*beta/)).toThrow(/group/);
    expect(() => onePassRegex(new RegExp("\\1alpha[^\\n]*beta"))).toThrow(/reference/);
    expect(() => onePassRegex(/alpha[^\n]*beta/g)).toThrow(/flag/);
    expect(() => onePassRegex(/alpha.*beta[^\n]*gamma/)).toThrow(/mixes/);
    expect(() => onePassRegex(/\(alpha\)[^\n]*beta/)).not.toThrow();
  });

  it("reads a line that repeats the first words in linear time", () => {
    const matcher = onePassRegex(/\balpha\b[^\n]*\bbeta\b[^\n]*\bgamma\b/i);
    expect(expectLinearScan("three parts", (n) => matcher.test("alpha beta ".repeat(n)), 400)).toBe(false);
  });
});
