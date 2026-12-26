import { describe, expect, it } from "vitest";
import { redactSecretText } from "../../src/analysis/anonSecrets.js";
import { KEY_HEADERS, pemKey, puttyKey, shownKeyLines, shownRows } from "./cutMaskingFixtures.js";

// #4263: a key whose line ends are WRITTEN (echo "...\n...", rsyslog's #012) and whose END line was cut
// away went to the AI readable. Every key here is made up and built at run time.

/** [name, what stands between two lines of the key]. */
const BREAKS: readonly (readonly [string, string])[] = [
  ["\\n", "\\n"],
  ["\\r\\n", "\\r\\n"],
  ["\\n inside JSON in a string", "\\\\n"],
  ["#012", "#012"],
  ["#015#012", "#015#012"],
];

describe.each(BREAKS)("a cut key with %s written out as its line end", (_name, brk) => {
  it("loses every row, wherever the cut lands", () => {
    const key = pemKey("RSA PRIVATE KEY", 6);
    const text = `echo "${key.slice(0, -1).join(brk)}`;
    for (let cut = text.length - 140; cut <= text.length; cut++) {
      const out = redactSecretText(text.slice(0, cut));
      expect(shownKeyLines(out, key), `cut at ${cut}`).toEqual([]);
    }
  });

  it.each(Object.entries(KEY_HEADERS))("%s with header lines", (what, headers) => {
    const key = pemKey(what, 8, headers);
    expect(shownKeyLines(redactSecretText(key.slice(0, -1).join(brk)), key)).toEqual([]);
  });

  it("a PuTTY key", () => {
    const { lines, privateRows } = puttyKey({ mac: false });
    const from = lines.indexOf(`Private-Lines: ${privateRows.length}`);
    expect(shownRows(redactSecretText(lines.slice(from).join(brk)), privateRows)).toEqual([]);
  });
});

it("keeps the text after a key that is written on one line", () => {
  const key = pemKey("RSA PRIVATE KEY", 4);
  const out = redactSecretText(`echo "${key.join("\\n")}\\n" > /tmp/k; ls -la /tmp/k`);
  expect(out).toContain("> /tmp/k; ls -la /tmp/k");
  expect(shownKeyLines(out, key)).toEqual([]);
});

it("stays linear on a long run of written breaks after a BEGIN line", () => {
  const begin = pemKey("RSA PRIVATE KEY", 1)[0];
  const started = performance.now();
  for (const run of ["\\n", "#012", "\\", "#01"]) redactSecretText(`${begin}${run.repeat(20_000)}`);
  redactSecretText(`${begin}\n`.repeat(2_000));
  expect(performance.now() - started).toBeLessThan(2_000);
});
