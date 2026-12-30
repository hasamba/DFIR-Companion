import { mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import {
  HuntLibraryStore,
  MAX_LIBRARY_ENTRIES,
  type HuntLibraryContent,
} from "../../src/analysis/huntLibraryStore.js";
import { libraryFile, MAX_IMPORT_BYTES, parseLibraryFile } from "../../src/analysis/huntLibraryFile.js";

const content = (name: string, query = "severity=High"): HuntLibraryContent => ({
  name,
  description: "",
  query,
  dataset: "forensic",
  variables: [],
});

let dir: string;
let store: HuntLibraryStore;

beforeEach(async () => {
  dir = join(await mkdtemp(join(tmpdir(), "dfir-hunt-library-")), "hunt-library");
  store = new HuntLibraryStore(dir);
});

describe("hunt library store (#4388)", () => {
  it("adds, replaces and deletes entries", async () => {
    const added = await store.add(content("first"), "alice");
    expect((await store.list()).map((e) => [e.name, e.addedBy])).toEqual([["first", "alice"]]);
    await store.replace(added.id, content("second"), added.revision);
    expect((await store.get(added.id))?.name).toBe("second");
    expect(await store.remove(added.id, added.revision + 1)).toBe(true);
    expect(await store.list()).toEqual([]);
    expect(await store.remove(added.id, added.revision + 1)).toBe(false);
  });

  it("never gives two entries one name", async () => {
    const first = await store.add(content("Hunt"), "alice");
    await expect(store.add(content(" hunt "), "bob")).rejects.toMatchObject({ current: { id: first.id } });
    const second = await store.add(content("other"), "bob");
    await expect(store.replace(second.id, content("HUNT"), second.revision)).rejects.toMatchObject({
      current: { id: first.id },
    });
  });

  it("imports without overwriting: same content skipped, another content renamed", async () => {
    await store.add(content("Hunt"), "alice");
    const result = await store.importEntries(
      [content("hunt"), content("Hunt", "severity=Low"), content("Hunt", "severity=Medium")],
      "bob",
    );
    expect(result.skipped).toEqual(["hunt"]);
    expect(result.renamed.map((r) => r.to)).toEqual(["Hunt (2)", "Hunt (3)"]);
    expect((await store.list()).map((e) => e.query)).toContain("severity=High");
    expect((await store.list()).length).toBe(3);
  });

  it(`holds at most ${MAX_LIBRARY_ENTRIES} entries and says what did not fit`, async () => {
    const many = Array.from({ length: MAX_LIBRARY_ENTRIES + 2 }, (_, i) => content(`h${i}`));
    const result = await store.importEntries(many, "bob");
    expect(result.added.length).toBe(MAX_LIBRARY_ENTRIES);
    expect(result.rejected.map((r) => r.reason)).toEqual([
      expect.stringMatching(/library is full.*5 MB/),
      expect.stringMatching(/Export the library, then delete old hunts/),
    ]);
    await expect(store.add(content("one more"), "bob")).rejects.toThrow(/full/);
  });

  it("refuses to replace or delete an entry another session changed", async () => {
    const seen = await store.add(content("shared"), "alice");
    await store.replace(seen.id, content("shared", "severity=Low"), seen.revision);
    await expect(store.replace(seen.id, content("shared"), seen.revision)).rejects.toMatchObject({
      current: { revision: seen.revision + 1, query: "severity=Low" },
    });
    await expect(store.remove(seen.id, seen.revision)).rejects.toThrow(/changed/);
    expect((await store.get(seen.id))?.query).toBe("severity=Low");
  });

  it("exports a full library that imports again, and says when it is too big", async () => {
    const big = (i: number) => ({
      ...content(`h${i}`),
      description: "é".repeat(2000),
      query: `description="${"q".repeat(5600)}${i}"`,
    });
    const all = Array.from({ length: MAX_LIBRARY_ENTRIES }, (_, i) => big(i));
    const filled = await store.importEntries(all, "alice");
    expect(filled.added.length).toBe(MAX_LIBRARY_ENTRIES);
    const file = JSON.stringify(libraryFile(await store.list()));
    expect(Buffer.byteLength(file)).toBeGreaterThan(MAX_IMPORT_BYTES * 0.9);
    expect(Buffer.byteLength(file)).toBeLessThanOrEqual(MAX_IMPORT_BYTES);
    const other = new HuntLibraryStore(join(dir, "other"));
    const back = await other.importEntries(parseLibraryFile(JSON.parse(file)).entries, "bob");
    expect(back.added.length).toBe(MAX_LIBRARY_ENTRIES);

    const first = (await store.list())[0];
    const huge = {
      ...content(first.name),
      query: `description="${"q".repeat(19_000)}"`,
      description: "é".repeat(2000),
    };
    await expect(
      (async () => {
        for (const entry of (await store.list()).slice(0, 100)) {
          await store.replace(entry.id, { ...huge, name: entry.name }, entry.revision);
        }
      })(),
    ).rejects.toThrow(/5 MB.*Export the library, then delete old hunts/);
    expect(Buffer.byteLength(JSON.stringify(libraryFile(await store.list())))).toBeLessThanOrEqual(
      MAX_IMPORT_BYTES,
    );
  });

  it("keeps a copy of a damaged file before writing over it", async () => {
    await store.add(content("good"), "alice");
    const file = join(dir, "library.json");
    const rows = JSON.parse(await readFile(file, "utf8")) as unknown[];
    await writeFile(file, JSON.stringify([...rows, { id: 7 }]));
    expect((await store.list()).length).toBe(1);
    await store.add(content("new"), "alice");
    expect((await readdir(dir)).some((n) => n.startsWith("library.json.corrupt-"))).toBe(true);
  });
});
