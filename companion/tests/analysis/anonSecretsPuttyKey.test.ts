import { describe, expect, it } from "vitest";
import { redactSecretText, SECRET_PLACEHOLDER as PH } from "../../src/analysis/anonSecrets.js";
import { expectLinearScan } from "../helpers/growth.js";
import { masked, puttyKey, shownRows } from "./cutMaskingFixtures.js";

// #4236: a PuTTY private key file has no BEGIN line, so its private rows went to the AI in clear.

const NEXT = "2026-12-25 10:00:00 user logged on";
const BOOLS = [true, false];
// 640 bytes: many rows and a short last one. 36 bytes: one row, as an Ed25519 key has.
const FILES = ([2, 3] as const).flatMap((version) =>
  BOOLS.flatMap((encrypted) =>
    [640, 36].flatMap((privateBytes) =>
      BOOLS.map((mac) => {
        const name = `version ${version}, ${encrypted ? "" : "not "}encrypted, ${privateBytes} bytes, ${mac ? "" : "no "}MAC`;
        return [name, puttyKey({ version, encrypted, privateBytes, mac })] as const;
      }),
    ),
  ),
);
const SHAPES: readonly (readonly [string, (lines: readonly string[]) => string])[] = [
  ["LF", (l) => l.join("\n")],
  ["CRLF", (l) => l.join("\r\n")],
  ["indented", (l) => l.map((x) => `    ${x}`).join("\n")],
  ["row numbers", (l) => l.map((x, i) => `${i + 1}: ${x}`).join("\n")],
];

describe.each(FILES)("a PuTTY key, %s", (_name, key) => {
  it.each(SHAPES)("%s: only the private rows go", (_shape, write) => {
    const text = write(["log start", ...key.lines, NEXT]);
    const out = redactSecretText(text);
    expect(shownRows(text, key.privateRows)).not.toEqual([]);
    expect(shownRows(out, key.privateRows)).toEqual([]);
    expect(shownRows(out, key.publicRows)).toEqual(shownRows(text, key.publicRows));
    expect(out).toContain(`Private-Lines: ${key.privateRows.length} ${PH}`);
    expect(out.split("\n").at(-1)).toBe(text.split("\n").at(-1));
    expect(redactSecretText(out)).toBe(out);
    expect(shownRows(masked(text), key.privateRows)).toEqual([]);
  });

  it("one line, as an import stores it", () => {
    const out = redactSecretText(`journald [app]: ${key.lines.join(" ")}`);
    expect(shownRows(out, key.privateRows)).toEqual([]);
    expect(shownRows(out, key.publicRows)).toEqual(shownRows(key.lines.join(" "), key.publicRows));
    expect(redactSecretText(out)).toBe(out);
  });
});

describe("a PuTTY key: the edges", () => {
  it("replaces the rows and keeps the lines around them", () => {
    const { lines, privateRows } = puttyKey();
    const start = lines.indexOf(`Private-Lines: ${privateRows.length}`);
    const kept = [...lines.slice(0, start), `${lines[start]} ${PH}`, lines.at(-1), NEXT];
    expect(redactSecretText([...lines, NEXT].join("\n"))).toBe(kept.join("\n"));
  });

  it.each(["\n", " "])("a key cut at any place shows no 16 characters of a private row (glue %j)", (glue) => {
    const { lines, privateRows } = puttyKey({ privateBytes: 160 });
    const text = lines.join(glue);
    for (let end = text.indexOf("Private-Lines"); end <= text.length; end++) {
      for (const mark of ["", "…"]) {
        const out = redactSecretText(text.slice(0, end) + mark);
        expect(shownRows(out, privateRows), `cut at ${end}`).toEqual([]);
      }
    }
  });

  it("a PEM key after a PuTTY key is hidden on its own", () => {
    const { lines } = puttyKey();
    const [open, close] = ["BEGIN", "END"].map((w) => `${"-".repeat(5)}${w} PRIVATE KEY${"-".repeat(5)}`);
    const out = redactSecretText([...lines, open, "QUJD".repeat(16), close, NEXT].join("\n"));
    expect(out.endsWith(`${lines.at(-1)}\n${PH}\n${NEXT}`)).toBe(true);
  });

  it.each([
    "Private-Lines: 14",
    "the file says Private-Lines: 14 and it has no rows",
    `Private-Lines: 14\n${NEXT}`,
    `Private-Lines: 14 Private-MAC: ${"4e5f6a7b".repeat(8)}`,
    "Private-Lines: none",
  ])("leaves %j unchanged", (text) => {
    expect(redactSecretText(text)).toBe(text);
  });

  it("scans repeated starts, rows and keys in linear time", () => {
    const { lines, privateRows } = puttyKey();
    for (const glue of ["\n", " "]) {
      const start = `Private-Lines: 14${glue}`;
      const rows = `${start}${`${privateRows[0]}${glue}`.repeat(5)}`;
      expectLinearScan("PuTTY starts", (n) => redactSecretText(start.repeat(n)), 1000);
      expectLinearScan("PuTTY rows", (n) => redactSecretText(rows.repeat(n)), 100);
      expectLinearScan("PuTTY keys", (n) => redactSecretText(`${lines.join(glue)}${glue}`.repeat(n)), 20);
    }
  });
});
