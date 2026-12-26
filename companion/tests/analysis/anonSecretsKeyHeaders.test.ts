import { describe, expect, it } from "vitest";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { expectLinearScan } from "../helpers/growth.js";
import { KEY_HEADERS, pemKey, shownKeyLines } from "./cutMaskingFixtures.js";

// #4222: a key without its END line was hidden by its base64 body, which had to start right after the
// BEGIN line. Header lines of the key's own (Proc-Type, Version, Comment) stopped that at the first one.

const TYPES = Object.entries(KEY_HEADERS);
const NEXT = "2026-12-25 10:00:00 user logged on";
/** A key with its header lines, cut before its END line. */
const cutKey = (what: string, lines = 25): string[] => pemKey(what, lines, KEY_HEADERS[what]).slice(0, -1);
const numbered = (lines: readonly string[]): string => lines.map((l, i) => `${i + 1}: ${l}`).join("\n");

describe.each(TYPES)("a %s with header lines and no END line (#4222)", (what, headers) => {
  const key = cutKey(what);

  it.each([
    ["separate lines", "\n"],
    ["CRLF", "\r\n"],
    ["indented", "\n    "],
  ])("%s", (_n, newline) => {
    expect(redactSecretText(`key: ${key.join(newline)}`)).toBe(`key: ${PH}`);
  });

  it("one line, as an import stores it", () => {
    const line = key.join(" ").replace(/\s+/g, " ");
    expect(redactSecretText(`journald [app]: ${line}`)).toBe(`journald [app]: ${PH}`);
    expect(shownKeyLines(redactSecretText(line.slice(0, 600)), key)).toEqual([]);
  });

  it("row numbers: the next row keeps its number and text", () => {
    expect(redactSecretText(numbered([...key, NEXT, NEXT]))).toBe(
      `1: ${PH}\n${key.length + 1}: ${NEXT}\n${key.length + 2}: ${NEXT}`,
    );
  });

  it("no row numbers: the next row reads as after a key without header lines", () => {
    const plain = pemKey(what, 25).slice(0, -1);
    expect(redactSecretText([...key, NEXT].join("\n"))).toBe(redactSecretText([...plain, NEXT].join("\n")));
  });

  it("a cut inside the header lines, and one inside the key", () => {
    const text = key.join("\n");
    const body = text.indexOf(key[headers.length + 1]);
    for (let end = key[0].length; end < body + 200; end++) {
      const out = redactSecretText(text.slice(0, end));
      expect(out.startsWith(PH), `cut at ${end}`).toBe(true);
      if (end > body) expect(out, `cut at ${end}`).toBe(PH);
    }
  });

  it("a whole key is one marker, as before", () => {
    const whole = pemKey(what, 25, headers);
    expect(redactSecretText(`a\n${whole.join("\n")}\n${NEXT}`)).toBe(`a\n${PH}\n${NEXT}`);
    expect(redactSecretText(`${numbered([...whole, NEXT])}`)).toBe(`1: ${PH}\n${whole.length + 1}: ${NEXT}`);
  });
});

describe("text after a BEGIN line that is no key header (#4222)", () => {
  const [begin] = pemKey();

  it("keeps a log row with a word and a colon", () => {
    for (const row of ["Error: key not readable", "sshd: Version mismatch", "Proc-Type unknown"])
      expect(redactSecretText(`1: ${begin}\n2: ${row}`)).toBe(`1: ${PH}\n2: ${row}`);
  });

  it("keeps a one-line remark that no key text follows", () => {
    expect(redactSecretText(`${begin} Comment: rotated by the admin`)).toBe(`${PH}: rotated by the admin`);
  });

  it.each(TYPES)("scans repeated %s starts in linear time", (what) => {
    const key = cutKey(what, 4);
    for (const glue of ["\n", " "]) {
      const starts = `${key.slice(0, 2).join(glue)}${glue}`;
      expectLinearScan(`${what} starts`, (n) => redactSecretText(starts.repeat(n)), 40);
      expectLinearScan(`${what} keys`, (n) => redactSecretText(`${key.join(glue)}${glue}`.repeat(n)), 20);
    }
  });
});
