import { describe, expect, it } from "vitest";
import { assignShards } from "./balancedSequencer.js";

const same = (path: string): string => path;

describe("assignShards", () => {
  const files = Array.from({ length: 50 }, (_, i) => `tests/f${i}.test.ts`);

  it("runs every file exactly once", () => {
    expect(assignShards(files, same, 6).flat().sort()).toEqual([...files].sort());
  });

  it("gives the same split whatever order the files were discovered in", () => {
    expect(assignShards([...files].reverse(), same, 6)).toEqual(assignShards(files, same, 6));
  });

  it("keeps slow files apart", () => {
    const seconds = { [files[0]]: 60, [files[1]]: 60 };
    const shards = assignShards(files, same, 2, seconds);
    expect(shards.map((s) => s.filter((f) => f in seconds).length)).toEqual([1, 1]);
  });
});
