import { describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { DropIngestBinary } from "../../src/composition/dropRetryCopy.js";
import {
  DIE_HERE,
  dropCrashWorld,
  dropIncarnation,
  LEGACY_BTM_HEX,
  type DropCrashWorld,
} from "../helpers/dropCrashWorld.js";

// #3901: a dropped macOS .btm whose import stored its copy and merged, then the server stopped before
// the file left drop/. The retry must reuse that copy — one copy, one custody record, one
// imports-index line — the way a text drop already does (#3884). An altered copy is stored anew.

const NAME = "backgrounditems.btm";
const BYTES = Buffer.from(LEGACY_BTM_HEX, "hex");
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

async function crashAfterMerge(w: DropCrashWorld): Promise<void> {
  let merged = 0;
  const dying: DropIngestBinary = async (...args) => {
    await w.ingest.ingestMacLoginItemStreamed(...args);
    merged++;
    return DIE_HERE();
  };
  const drops = dropIncarnation(w, { ingestMacLoginItemBinary: dying });
  await drops.scanCaseDrops("c1"); // settle pass
  void drops.scanCaseDrops("c1");
  await vi.waitFor(() => expect(merged).toBe(1), { timeout: 15_000 });
}

async function restartAndSweep(w: DropCrashWorld): Promise<void> {
  const drops = dropIncarnation(w, { ingestMacLoginItemBinary: w.ingest.ingestMacLoginItemStreamed });
  await drops.scanCaseDrops("c1");
  await drops.scanCaseDrops("c1");
}

const storedCopies = (w: DropCrashWorld) =>
  readdir(w.store.importsDir("c1")).then((n) => n.filter((f) => f.endsWith(NAME)).sort());
const indexLines = async (w: DropCrashWorld) =>
  (await readFile(w.store.importsLogPath("c1"), "utf8")).split("\n").filter((l) => l.includes(NAME));
const forensicTotal = async (w: DropCrashWorld) =>
  (await w.stateStore.queryForensicTimeline("c1", { limit: 1 })).total;

describe("a dropped .btm the server stopped after it merged (#3901)", () => {
  it("reuses the stored copy on the retry", async () => {
    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, NAME), BYTES);
    await crashAfterMerge(w);
    const before = await forensicTotal(w);
    expect(before).toBeGreaterThan(0);
    expect(await storedCopies(w)).toEqual([`0001_${NAME}`]);

    await restartAndSweep(w);

    expect(await storedCopies(w)).toEqual([`0001_${NAME}`]);
    expect(w.announced.filter((h) => h === sha(BYTES))).toHaveLength(1);
    expect(await indexLines(w)).toHaveLength(1);
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(NAME);
    expect(await forensicTotal(w)).toBe(before);
  }, 30_000);

  it("stores a new copy when the recorded copy was altered", async () => {
    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, NAME), BYTES);
    await crashAfterMerge(w);
    await writeFile(join(w.store.importsDir("c1"), `0001_${NAME}`), Buffer.concat([BYTES, Buffer.from("x")]));

    await restartAndSweep(w);

    expect(await storedCopies(w)).toEqual([`0001_${NAME}`, `0002_${NAME}`]);
    expect(sha(await readFile(join(w.store.importsDir("c1"), `0002_${NAME}`)))).toBe(sha(BYTES));
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(NAME);
  }, 30_000);
});
