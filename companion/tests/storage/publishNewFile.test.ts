// #4436: a new file appears under its name only when complete, and never replaces another.
import { describe, it, expect, vi, beforeEach } from "vitest";
import { mkdtemp, readFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type * as FsPromises from "node:fs/promises";

const hooks = vi.hoisted(() => ({ noHardLinks: false }));

vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof FsPromises>();
  return {
    ...real,
    link: async (...args: Parameters<typeof real.link>) => {
      if (hooks.noHardLinks) throw Object.assign(new Error("EPERM: injected"), { code: "EPERM" });
      return real.link(...args);
    },
  };
});

const { publishNewFile } = await import("../../src/storage/publishNewFile.js");
const { isAtomicWriteTempPath } = await import("../../src/storage/atomicWrite.js");

describe.each([false, true])("publishNewFile (no hard links: %s)", (noHardLinks) => {
  let dir: string;
  beforeEach(async () => {
    hooks.noHardLinks = noHardLinks;
    dir = await mkdtemp(join(tmpdir(), "dfir-publish-"));
  });

  it("lets exactly one of two writers of the same name win, and leaves no temp file", async () => {
    const target = join(dir, "a.json");
    const results = await Promise.all([publishNewFile(target, "one"), publishNewFile(target, "two")]);
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(await readFile(target, "utf8")).toBe(results[0] ? "one" : "two");
    expect(await publishNewFile(target, "three")).toBe(false);
    expect((await readdir(dir)).filter(isAtomicWriteTempPath)).toEqual([]);
    expect(await readdir(dir)).toEqual(["a.json"]);
  });

  it("rejects when the folder does not exist", async () => {
    await expect(publishNewFile(join(dir, "missing", "a.json"), "x")).rejects.toThrow();
  });
});
