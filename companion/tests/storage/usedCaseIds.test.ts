// #3190: a damaged used-id ledger used to read as empty, and the next remember() wrote only the new
// id over it — so a deleted case's incident number could be issued again. Damaged content is now
// salvaged and kept aside; an I/O error writes nothing.
import { describe, it, expect, beforeEach } from "vitest";
import { mkdir, mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { USED_IDS_FILENAME, UsedCaseIds } from "../../src/storage/usedCaseIds.js";
import { isValidCaseId } from "../../src/storage/caseStore.js";

let root: string;
let ledger: UsedCaseIds;
const path = (): string => join(root, USED_IDS_FILENAME);
const copies = async (): Promise<string[]> =>
  (await readdir(root)).filter((f) => f.startsWith(`${USED_IDS_FILENAME}.corrupt-`));
const stored = async (): Promise<unknown> => JSON.parse(await readFile(path(), "utf8"));

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-3190-ledger-"));
  ledger = new UsedCaseIds(root, isValidCaseId);
});

describe("used case id ledger damage (#3190)", () => {
  it("a stray byte after the array: every id survives the next remember, and the bad file is kept", async () => {
    await ledger.remember(["IR-1", "IR-2", "IR-3"]);
    const damaged = `${await readFile(path(), "utf8")}x`;
    await writeFile(path(), damaged);

    expect(await ledger.list()).toEqual(["IR-1", "IR-2", "IR-3"]);
    await ledger.remember(["IR-4"]);
    expect(await stored()).toEqual(["IR-1", "IR-2", "IR-3", "IR-4"]);
    const kept = await copies();
    expect(kept).toHaveLength(1);
    expect(await readFile(join(root, kept[0]), "utf8")).toBe(damaged);
  });

  it("a truncated tail salvages the intact ids", async () => {
    await writeFile(path(), '[\n  "IR-1",\n  "IR-2",\n  "IR-');
    await ledger.remember(["IR-9"]);
    expect(await stored()).toEqual(["IR-1", "IR-2", "IR-9"]);
    expect(await copies()).toHaveLength(1);
  });

  it("a damaged ledger is healed even when the id is already known", async () => {
    await writeFile(path(), '["IR-1", "IR-2"]garbage');
    await ledger.remember(["IR-1"]);
    expect(await stored()).toEqual(["IR-1", "IR-2"]);
    expect(await copies()).toHaveLength(1);
  });

  it("non-array JSON is copied aside and replaced by the new id", async () => {
    await writeFile(path(), "{}");
    await ledger.remember(["IR-5"]);
    expect(await stored()).toEqual(["IR-5"]);
    expect(await copies()).toHaveLength(1);
  });

  it("an I/O error writes nothing: remember rejects and list reads as empty", async () => {
    await mkdir(path());
    await expect(ledger.remember(["IR-6"])).rejects.toThrow();
    expect(await ledger.list()).toEqual([]);
    expect(await copies()).toHaveLength(0);
    expect((await readdir(path())).length).toBe(0);
  });

  it("a clean ledger is never copied", async () => {
    await ledger.remember(["IR-1"]);
    await ledger.remember(["IR-2"]);
    expect(await stored()).toEqual(["IR-1", "IR-2"]);
    expect(await copies()).toHaveLength(0);
  });
});
