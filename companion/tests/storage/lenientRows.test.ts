// #3188: one row the schema rejects must not turn a side file into [] (which the next save then
// writes back), and the damaged file is kept aside before the first write replaces it.
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, readdir, readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { z } from "zod";
import {
  keepDamagedCopy,
  lenientRows,
  preserveIfDamaged,
  lenientMap,
} from "../../src/storage/lenientRows.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { isCaseWriteRefused } from "../../src/storage/caseIncarnation.js";

const row = z.object({ id: z.string(), text: z.string() });
const rows = lenientRows(row);

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-3188-lenient-"));
});

const copiesIn = async (d: string): Promise<string[]> =>
  (await readdir(d)).filter((f) => f.includes(".corrupt-"));

describe("lenientRows (#3188)", () => {
  it("keeps every valid row and drops only the bad one", () => {
    expect(rows.parse([{ id: "a", text: "x" }, { id: "b" }, { id: "c", text: "y" }])).toEqual([
      { id: "a", text: "x" },
      { id: "c", text: "y" },
    ]);
  });

  it("reads a non-array as an empty list", () => {
    expect(rows.parse({ id: "a" })).toEqual([]);
    expect(rows.parse(null)).toEqual([]);
  });
});

describe("preserveIfDamaged (#3188)", () => {
  it("copies a file holding a rejected row aside, with the original bytes", async () => {
    const path = join(dir, "comments.json");
    const bytes = JSON.stringify([{ id: "a", text: "x" }, { id: "b" }]);
    await writeFile(path, bytes);
    const copy = await preserveIfDamaged(path, row);
    expect(copy).not.toBeNull();
    expect(basename(copy as string)).not.toContain(":"); // the stamp has no colons (Windows file names)
    expect(await copiesIn(dir)).toHaveLength(1);
    expect(await readFile(copy as string, "utf8")).toBe(bytes);
  });

  it("copies unparseable JSON and a non-array aside", async () => {
    const bad = join(dir, "a.json");
    const obj = join(dir, "b.json");
    await writeFile(bad, '[{"id":"a","text":"x"}]x');
    await writeFile(obj, "{}");
    expect(await preserveIfDamaged(bad, row)).not.toBeNull();
    expect(await preserveIfDamaged(obj, row)).not.toBeNull();
    expect(await copiesIn(dir)).toHaveLength(2);
  });

  it("does nothing for a clean file or a missing one", async () => {
    const path = join(dir, "clean.json");
    await writeFile(path, JSON.stringify([{ id: "a", text: "x" }]));
    expect(await preserveIfDamaged(path, row)).toBeNull();
    expect(await preserveIfDamaged(join(dir, "missing.json"), row)).toBeNull();
    expect(await copiesIn(dir)).toHaveLength(0);
  });

  it("never recreates a deleted case's folder", async () => {
    const store = new CaseStore(dir);
    await store.createCase({ caseId: "c3188", name: "n", investigator: "alice", aiProvider: null });
    const stateDir = store.stateDir("c3188");
    await mkdir(stateDir, { recursive: true });
    await writeFile(join(stateDir, "comments.json"), "[{}]");
    await store.updateCaseMeta("c3188", { status: "closed" });
    await store.deleteCaseFolder("c3188");
    const err = await keepDamagedCopy(join(stateDir, "comments.json")).catch((e: unknown) => e);
    expect(isCaseWriteRefused(err)).toBe(true);
    expect(existsSync(stateDir)).toBe(false);
  });
});

describe("a row with one damaged field", () => {
  const row = z.object({
    id: z.string(),
    note: z.string().optional(),
    url: z.string().optional(),
    status: z.string().optional(),
  });
  const read = (value: unknown) => lenientRows(row).parse([value]);

  it("loses only that field when it is optional and decides nothing", () => {
    expect(read({ id: "a", note: 42, url: "u" })).toEqual([{ id: "a", url: "u" }]);
    expect(lenientMap(row).parse({ k: { id: "a", note: null } })).toEqual({ k: { id: "a" } });
  });

  it("stays out when the field is required, decides something, or is one of two damaged", () => {
    expect(read({ id: 42, note: "n" })).toEqual([]);
    expect(read({ id: "a", status: 42 })).toEqual([]);
    expect(read({ id: "a", note: 42, url: 7 })).toEqual([]);
  });
});

describe("the file of a row that lost a field", () => {
  it("is copied aside before a write", async () => {
    const path = join(dir, "rows.json");
    await writeFile(path, JSON.stringify([{ id: "a", note: 42 }]));
    await preserveIfDamaged(path, z.object({ id: z.string(), note: z.string().optional() }));
    expect((await readdir(dir)).filter((f) => f.includes(".corrupt-"))).toHaveLength(1);
  });
});
