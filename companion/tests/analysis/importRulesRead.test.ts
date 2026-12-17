import { describe, expect, it } from "vitest";
import {
  collectRulesReads,
  consumeImportRulesHash,
  noteRulesRead,
  withRulesReadFor,
} from "../../src/analysis/importRulesRead.js";

// #3747: the rules hash a stored file's pre-grade read reaches that file's run record.

let n = 0;
const fresh = (): string => `file-${n++}.json`;

describe("withRulesReadFor / consumeImportRulesHash", () => {
  it("hands the one read to the file's record, once", async () => {
    const f = fresh();
    await withRulesReadFor("c1", f, async () => noteRulesRead("hash-a"));
    expect(consumeImportRulesHash("c1", f)).toBe("hash-a");
    expect(consumeImportRulesHash("c1", f)).toBeUndefined();
  });

  it("two reads of the same rules are one read", async () => {
    const f = fresh();
    await withRulesReadFor("c1", f, async () => {
      noteRulesRead("hash-a");
      noteRulesRead("hash-a");
    });
    expect(consumeImportRulesHash("c1", f)).toBe("hash-a");
  });

  it("reads that disagree name nothing: the record falls back to the active rules", async () => {
    const f = fresh();
    await withRulesReadFor("c1", f, async () => {
      noteRulesRead("hash-a");
      noteRulesRead("hash-b");
    });
    expect(consumeImportRulesHash("c1", f)).toBeUndefined();
  });

  it("an attempt that reads no rules never inherits an earlier attempt's hash", async () => {
    const f = fresh();
    await withRulesReadFor("c1", f, async () => noteRulesRead("hash-a")); // a failed first attempt
    await withRulesReadFor("c1", f, async () => undefined); // the retry, with the tagger off
    expect(consumeImportRulesHash("c1", f)).toBeUndefined();
  });

  it("keeps the read when the import throws after it (a cancel that kept merged rows)", async () => {
    const f = fresh();
    await expect(
      withRulesReadFor("c1", f, async () => {
        noteRulesRead("hash-a");
        throw new Error("cancelled");
      }),
    ).rejects.toThrow("cancelled");
    expect(consumeImportRulesHash("c1", f)).toBe("hash-a");
  });

  it("nested wraps of one file share the outer collector: one verdict", async () => {
    const f = fresh();
    await withRulesReadFor("c1", f, async () => {
      noteRulesRead("hash-a");
      await withRulesReadFor("c1", f, async () => noteRulesRead("hash-b"));
    });
    expect(consumeImportRulesHash("c1", f)).toBeUndefined(); // A and B disagree

    const g = fresh();
    await withRulesReadFor("c1", g, async () => {
      await withRulesReadFor("c1", g, async () => noteRulesRead("hash-b"));
    });
    expect(consumeImportRulesHash("c1", g)).toBe("hash-b");
  });

  it("files are kept apart, and by case", async () => {
    const f = fresh();
    const g = fresh();
    await withRulesReadFor("c1", f, async () => noteRulesRead("hash-a"));
    await withRulesReadFor("c1", g, async () => noteRulesRead("hash-b"));
    expect(consumeImportRulesHash("c2", f)).toBeUndefined();
    expect(consumeImportRulesHash("c1", g)).toBe("hash-b");
    expect(consumeImportRulesHash("c1", f)).toBe("hash-a");
  });

  it("a read outside any collector is dropped", async () => {
    noteRulesRead("hash-z");
    let got: string | undefined = "unset";
    await collectRulesReads(
      async () => undefined,
      (h) => (got = h),
    );
    expect(got).toBeUndefined();
  });
});
