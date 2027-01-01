// GUARDRAIL: values glued together must not reach the AI in clear.
//
// 110 of the 754 breakages fixed between 2026-11-15 and 2027-01-01 were the anonymizer, and nearly all
// had one shape: two values with nothing, or the wrong thing, between them, so one detector's word
// boundary failed on the other's text. Each fix added a test for its own shape. This asks the general
// question instead: every pair of values, every separator, plus random longer records.
//
// Three invariants, each of which has broken in production:
//   leak               no part of a planted value is readable after masking
//   round-trip         restore(apply(x)) === x when nothing one-way was redacted
//   seeded-masks-less  a call that starts from saved tokens hides at least what a fresh call hides
//
// Replayed on history: 1930 failing junctions in June, 676 in August, 265 before #3088, 18 before #3172, 0 after.
//
// anonymizer-open-shapes.json lists the junctions that leak TODAY. It may only shrink: a new leak
// fails, and so does a listed shape that no longer leaks (delete its line). Do not add a line to make
// a change pass; that line is an address or a name going to the AI provider.
//
// Deterministic: fixed seed, no clock. A failure reproduces from the printed text alone.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { createAnonymizer } from "../../src/analysis/anonymize.js";
import { checkRecord, longRecords, pairRecords } from "./anonymizerFuzzCases.js";

const OPEN = new Set(
  JSON.parse(readFileSync(new URL("./anonymizer-open-shapes.json", import.meta.url), "utf8")) as string[],
);
// Leaks only inside a longer record, so the pair half cannot see them; kept out of longRecords only.
const LONG_ONLY = new Set([
  'user "" account',
  'user "7" account',
  'user "x" account',
  'account "" card',
  'account "x" sid',
]);

describe("anonymizer guardrail: glued and separated values", () => {
  it("masks every pair of values that is not on the open list, and the list holds nothing already fixed", () => {
    const failing = pairRecords().flatMap(({ junction, record }) =>
      checkRecord(createAnonymizer, record).map((v) => ({ junction, ...v })),
    );
    expect(failing.filter((v) => !OPEN.has(v.junction))).toEqual([]);
    const still = new Set(failing.map((v) => v.junction));
    expect([...OPEN].filter((j) => !still.has(j) && !LONG_ONLY.has(j))).toEqual([]);
  }, 60_000);

  it("masks random records of three and four values", () => {
    expect(longRecords(3000, OPEN).flatMap((r) => checkRecord(createAnonymizer, r))).toEqual([]);
  }, 60_000);
});
