import { mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it } from "vitest";
import {
  HuntLibraryStore,
  MAX_LIBRARY_ENTRIES,
  type HuntLibraryContent,
} from "../../src/analysis/huntLibraryStore.js";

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
    await store.replace(added.id, content("second"));
    expect((await store.get(added.id))?.name).toBe("second");
    expect(await store.remove(added.id)).toBe(true);
    expect(await store.list()).toEqual([]);
    expect(await store.remove(added.id)).toBe(false);
  });

  it("never gives two entries one name", async () => {
    const first = await store.add(content("Hunt"), "alice");
    await expect(store.add(content(" hunt "), "bob")).rejects.toMatchObject({ entryId: first.id });
    const second = await store.add(content("other"), "bob");
    await expect(store.replace(second.id, content("HUNT"))).rejects.toMatchObject({ entryId: first.id });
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
    expect(result.rejected.map((r) => r.reason)).toEqual(["the library is full", "the library is full"]);
    await expect(store.add(content("one more"), "bob")).rejects.toThrow(/full/);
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
