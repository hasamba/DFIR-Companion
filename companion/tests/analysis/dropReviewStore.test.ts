import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdir, mkdtemp, rm, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DROP_REVIEW_FILE, DropReviewStore, unexaminedNote } from "../../src/analysis/dropReviewStore.js";

const AT = new Date("2026-01-01T00:00:00Z");
const fileOf = (relpath: string) => ({ relpath, size: 10, mtimeMs: 1000, type: "mixed", from: "", to: "" });
const record = (relpath: string) =>
  JSON.stringify({ review: null, decisions: [{ ...fileOf(relpath), state: "later", at: "" }] });

describe("DropReviewStore: the record is parsed again only when its bytes change (#4349)", () => {
  let dir: string;
  let path: string;
  let store: DropReviewStore;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "drop-review-store-"));
    path = join(dir, DROP_REVIEW_FILE);
    store = new DropReviewStore(() => dir);
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  const paths = async (): Promise<string[]> => (await store.load("demo")).decisions.map((d) => d.relpath);
  const writeAt = async (text: string): Promise<{ size: number; mtimeMs: number }> => {
    await writeFile(path, text);
    await utimes(path, AT, AT);
    const { size, mtimeMs } = await stat(path);
    return { size, mtimeMs };
  };

  it("hands out the same frozen state while the file is unchanged", async () => {
    await writeFile(path, record("alfa.log"));
    const first = await store.load("demo");
    expect(await store.load("demo")).toBe(first);
    expect(Object.isFrozen(first.decisions[0])).toBe(true);
  });

  it("sees a rewrite that keeps the size and the modification time", async () => {
    const before = await writeAt(record("alfa.log"));
    expect(await paths()).toEqual(["alfa.log"]);
    expect(await writeAt(record("beta.log"))).toEqual(before);
    expect(await paths()).toEqual(["beta.log"]);
  });

  it("is empty again when the file is removed", async () => {
    await writeFile(path, record("alfa.log"));
    await store.load("demo");
    await rm(path);
    expect(await store.load("demo")).toEqual({ review: null, decisions: [] });
  });

  it("throws on every call for a broken or unreadable file, and loads it once repaired", async () => {
    await writeFile(path, record("alfa.log"));
    await store.load("demo");
    await writeFile(path, "{ broken");
    await expect(store.load("demo")).rejects.toThrow();
    await expect(store.load("demo")).rejects.toThrow();
    await rm(path);
    await mkdir(path);
    await expect(store.load("demo")).rejects.toThrow();
    await rm(path, { recursive: true });
    await writeFile(path, record("alfa.log"));
    expect(await paths()).toEqual(["alfa.log"]);
  });

  it("returns what a write left in the file, filtered as any read is", async () => {
    await writeFile(path, record("alfa.log"));
    await store.load("demo");
    const files = [fileOf("beta.log"), fileOf("../evil.log")];
    await store.open("demo", { id: "r1", createdAt: "", files });
    expect((await store.load("demo")).review?.files.map((f) => f.relpath)).toEqual(["beta.log"]);
    await store.setChoices("demo", "r1", { mixed: { choice: "import", picked: [] } });
    expect((await store.load("demo")).review?.choices.mixed.choice).toBe("import");
    await store.start("demo", "r1", { mixed: { choice: "import", picked: [] } });
    const after = await store.load("demo");
    expect(after.review).toBeNull();
    expect(after.decisions.map((d) => [d.relpath, d.state])).toEqual([
      ["alfa.log", "later"],
      ["beta.log", "import"],
    ]);
  });
});

describe("unexaminedNote: singular and plural (#4359)", () => {
  const waiting = (...names: string[]) =>
    unexaminedNote({
      review: null,
      decisions: names.map((n) => ({ ...fileOf(n), state: "later" as const, at: "" })),
    });

  it("speaks of one file in the singular to the end", () => {
    expect(waiting("a.log")).toMatch(
      /^1 collected file was .* It waits .* That nothing was found in it is not/,
    );
  });

  it("speaks of two files in the plural to the end", () => {
    expect(waiting("a.log", "b.log")).toMatch(
      /^2 collected files were .* They wait .* That nothing was found in them is not/,
    );
  });
});
