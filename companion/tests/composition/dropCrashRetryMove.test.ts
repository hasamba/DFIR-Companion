import { afterEach, describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { DropIngestBinary } from "../../src/composition/dropRetryCopy.js";
import { DIE_HERE, dropCrashWorld, dropIncarnation, LEGACY_BTM_HEX } from "../helpers/dropCrashWorld.js";

// #3933: a single-file drop import returned, then the server stopped before the file left drop/. The
// in-flight entry (and the stored copy it names) must still be there, so the retry reuses that copy —
// one copy, one custody record — instead of storing the file a second time. Synthetic data.

const NAME = "backgrounditems.btm";
const BYTES = Buffer.from(LEGACY_BTM_HEX, "hex");
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

afterEach(() => vi.restoreAllMocks());

describe("a single-file drop the server stopped after its import returned (#3933)", () => {
  it("keeps the in-flight entry until the move, so the retry reuses the stored copy", async () => {
    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, NAME), BYTES);

    // First incarnation: the import returns, then the process dies as the file is moved out of drop/.
    let returned = false;
    let dying = false;
    const ingest: DropIngestBinary = async (...args) => {
      const r = await w.ingest.ingestMacLoginItemStreamed(...args);
      returned = true;
      return r;
    };
    const realWrite = w.store.withCaseWrite.bind(w.store);
    vi.spyOn(w.store, "withCaseWrite").mockImplementation((path: string, fn: () => Promise<unknown>) => {
      if (returned && path === w.dropDir) {
        dying = true;
        return DIE_HERE();
      }
      return realWrite(path, fn);
    });
    const first = dropIncarnation(w, { ingestMacLoginItemBinary: ingest });
    await first.scanCaseDrops("c1"); // settle pass
    void first.scanCaseDrops("c1");
    await vi.waitFor(() => expect(dying).toBe(true), { timeout: 15_000 });
    vi.restoreAllMocks();
    expect(await readdir(w.dropDir)).toContain(NAME); // still in drop/: the move never happened

    // Restart.
    const next = dropIncarnation(w, { ingestMacLoginItemBinary: w.ingest.ingestMacLoginItemStreamed });
    await next.scanCaseDrops("c1");
    await next.scanCaseDrops("c1");

    const copies = (await readdir(w.store.importsDir("c1"))).filter((f) => f.endsWith(NAME));
    expect(copies).toEqual([`0001_${NAME}`]);
    expect(w.announced.filter((h) => h === sha(BYTES))).toHaveLength(1);
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(NAME);
    // The normal path leaves no entry behind once the file has moved.
    const marker = join(w.store.stateDir("c1"), "drop-inflight.json");
    const left = await readFile(marker, "utf8").catch(() => "");
    expect(left).not.toContain(NAME);
  }, 30_000);
});
