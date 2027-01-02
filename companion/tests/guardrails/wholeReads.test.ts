// GUARDRAIL: a file is read whole only after its size was looked at.
//
// Every readFile of companion/src, the link-refusing one too, is found by a source walk. One whose own function compares a size
// or hands on a byte limit before it passes. The rest are counted per file in whole-reads.json with
// what the file is; a new one fails until it reads through storage/boundedRead.ts or is added with a
// reason. The counts only shrink: a file with fewer uncapped reads than listed fails too.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { wholeReads } from "./wholeReads.js";

const { why, files } = JSON.parse(readFileSync(new URL("./whole-reads.json", import.meta.url), "utf8")) as {
  why: Record<string, string>;
  files: Record<string, [number, string]>;
};

describe("whole-file reads", () => {
  const all = wholeReads();

  it("take a size cap first, or are listed with what they read", () => {
    const uncapped: Record<string, number> = {};
    for (const r of all) if (!r.capped) uncapped[r.file] = (uncapped[r.file] ?? 0) + 1;
    const lines = (file: string) =>
      all
        .filter((r) => r.file === file && !r.capped)
        .map((r) => `${r.line}: ${r.path}`)
        .join(", ");
    expect(
      Object.entries(uncapped)
        .filter(([file, n]) => n > (files[file]?.[0] ?? 0))
        .map(([file]) => `${file} (${lines(file)}): cap the size first (storage/boundedRead.ts) or list it`),
    ).toEqual([]);
    expect(Object.keys(files).filter((file) => files[file][0] > (uncapped[file] ?? 0))).toEqual([]);
    expect(Object.values(files).filter(([, reason]) => !why[reason])).toEqual([]);
    expect(all.length).toBeGreaterThan(150);
  });
});
