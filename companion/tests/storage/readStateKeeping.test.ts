// A damaged state file is copied at the read that finds it, once; a file that cannot be read or
// copied throws, so no caller goes on with an empty value while the original is not safe.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { mkdir, mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const copying = vi.hoisted(() => ({ fails: false }));
vi.mock("node:fs/promises", async (importActual) => {
  const actual = await importActual<typeof import("node:fs/promises")>();
  return {
    ...actual,
    copyFile: async (...args: Parameters<typeof actual.copyFile>) => {
      if (copying.fails) throw Object.assign(new Error("no space left"), { code: "ENOSPC" });
      return actual.copyFile(...args);
    },
  };
});

const { onDamagedCopy, readStateKeeping, replaceStateFile } =
  await import("../../src/storage/lenientRows.js");
const { runReadOnly } = await import("../../src/storage/readOnlyScope.js");

const isList = (v: unknown): boolean => Array.isArray(v);

describe("readStateKeeping", () => {
  let dir: string;
  let path: string;
  const copies = async () => (await readdir(dir)).filter((f) => f.includes(".corrupt-"));
  beforeEach(async () => {
    copying.fails = false;
    dir = await mkdtemp(join(tmpdir(), "dfir-keep-"));
    path = join(dir, "side.json");
  });

  it("copies damaged content once, however often it is read and then replaced", async () => {
    await writeFile(path, "[{");
    const first = await readStateKeeping(path, isList);
    expect(first.value).toBeUndefined();
    expect(await readFile(first.copy!, "utf8")).toBe("[{");
    await Promise.all([readStateKeeping(path, isList), readStateKeeping(path, isList)]);
    await replaceStateFile(path, "[]", isList);
    expect(await copies()).toHaveLength(1);
  });

  it("tells the listener once, at the read", async () => {
    const heard: string[] = [];
    onDamagedCopy("test", (_path, copy) => heard.push(copy));
    await writeFile(path, "[{");
    const { copy } = await readStateKeeping(path, isList);
    expect(heard).toEqual([copy]);
    await readStateKeeping(path, isList);
    expect(heard).toHaveLength(1);
    onDamagedCopy("test", () => {});
  });

  it("adds no copy inside a preview, and still reads the file as damaged", async () => {
    await writeFile(path, "[{");
    const read = await runReadOnly(() => readStateKeeping(path, isList));
    expect(read).toEqual({ value: undefined, damaged: true, copy: null });
    expect(await copies()).toHaveLength(0);
  });

  it.each(["closed", "archived"])(
    "adds no copy to a %s case on a read, and does before a write",
    async (status) => {
      await writeFile(join(dir, "case.json"), JSON.stringify({ status }));
      await mkdir(join(dir, "state"));
      const side = join(dir, "state", "side.json");
      await writeFile(side, "[{");
      expect((await readStateKeeping(side, isList)).copy).toBeNull();
      expect(await readdir(join(dir, "state"))).toEqual(["side.json"]);
      await replaceStateFile(side, "[]", isList);
      expect(await readdir(join(dir, "state"))).toHaveLength(2);
    },
  );

  it("keeps a wrong-shaped value readable and copies it", async () => {
    await writeFile(path, '{"a":1}');
    expect((await readStateKeeping(path, isList)).value).toEqual({ a: 1 });
    expect(await copies()).toHaveLength(1);
  });

  it("throws when the copy fails, and tries again at the next read", async () => {
    await writeFile(path, "[{");
    copying.fails = true;
    await expect(readStateKeeping(path, isList)).rejects.toMatchObject({ code: "ENOSPC" });
    await expect(replaceStateFile(path, "[]", isList)).rejects.toMatchObject({ code: "ENOSPC" });
    expect(await readFile(path, "utf8")).toBe("[{");
    copying.fails = false;
    expect((await readStateKeeping(path, isList)).copy).not.toBeNull();
  });

  it("throws on a file that cannot be read, and reports a missing one as nothing", async () => {
    expect(await readStateKeeping(path, isList)).toEqual({ value: undefined, damaged: false, copy: null });
    await mkdir(path);
    await expect(readStateKeeping(path, isList)).rejects.toMatchObject({ code: "EISDIR" });
  });
});
