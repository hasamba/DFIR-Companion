import { afterEach, describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import type { DiskBatchIngest } from "../../src/composition/importIngestBatch.js";
import { DIE_HERE, dropCrashWorld, dropIncarnation, type DropCrashWorld } from "../helpers/dropCrashWorld.js";

// #3936: a drop batch of small gzipped CloudTrail files returned, then the server stopped while its
// members were being moved out of drop/. Each member's in-flight entry (and the stored copy it names)
// must stay until that member has moved, so the retry reuses the copy — one copy, one custody record
// per member — instead of storing the members still in drop/ a second time. Synthetic data.

const MEMBERS = ["ct_m1.json.gz", "ct_m2.json.gz", "ct_m3.json.gz"];
const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");
const member = (n: number): Buffer =>
  gzipSync(
    JSON.stringify({
      Records: Array.from({ length: 6 }, (_, i) => ({
        eventVersion: "1.09",
        userIdentity: { type: "IAMUser", arn: `arn:aws:iam::123456789012:user/ops${i}`, userName: `ops${i}` },
        eventTime: new Date(Date.UTC(2026, 10, n, 9, 0, i)).toISOString(),
        eventSource: "iam.amazonaws.com",
        eventName: "ListUsers",
        awsRegion: "us-east-1",
        sourceIPAddress: "198.51.100.9",
        eventID: `00000000-0000-4000-c00${n}-${String(i).padStart(12, "0")}`,
        eventType: "AwsApiCall",
      })),
    }),
  );

afterEach(() => vi.restoreAllMocks());

/** An incarnation with the disk batch wired in; `onReturned` runs once a batch has returned. */
function batchIncarnation(w: DropCrashWorld, onReturned?: () => void) {
  const real = w.ingest.dropBatch;
  const dropBatch: DiskBatchIngest = {
    ...real,
    ingestDiskBatch: async (...args) => {
      const r = await real.ingestDiskBatch(...args);
      onReturned?.();
      return r;
    },
  };
  return dropIncarnation(w, { ingestDiskFile: w.ingest.ingestDiskFile, dropBatch });
}

describe("a drop batch the server stopped while moving its members (#3936)", () => {
  it("keeps each member's in-flight entry until its move, so the retry reuses the stored copies", async () => {
    const w = await dropCrashWorld();
    const bodies = MEMBERS.map((_, i) => member(i + 1));
    for (const [i, m] of MEMBERS.entries()) await writeFile(join(w.dropDir, m), bodies[i]);

    // First incarnation: the batch returns, member 1 moves, then the process dies moving member 2.
    let batches = 0;
    let moves = 0;
    let dying = false;
    const realWrite = w.store.withCaseWrite.bind(w.store);
    vi.spyOn(w.store, "withCaseWrite").mockImplementation((path: string, fn: () => Promise<unknown>) => {
      if (batches && path === w.dropDir && ++moves === 2) {
        dying = true;
        return DIE_HERE();
      }
      return realWrite(path, fn);
    });
    const first = batchIncarnation(w, () => batches++);
    await first.scanCaseDrops("c1"); // settle pass
    void first.scanCaseDrops("c1");
    await vi.waitFor(() => expect(dying).toBe(true), { timeout: 15_000 });
    vi.restoreAllMocks();
    expect(batches).toBe(1); // the members were imported as one batch
    expect(await readdir(join(w.dropDir, "_processed"))).toEqual([MEMBERS[0]]);
    expect(await readdir(w.dropDir)).toEqual(expect.arrayContaining(MEMBERS.slice(1)));
    const marker = join(w.store.stateDir("c1"), "drop-inflight.json");
    const held = await readFile(marker, "utf8");
    expect(held).not.toContain(MEMBERS[0]); // moved: its entry is gone
    for (const m of MEMBERS.slice(1)) expect(held).toContain(m); // still in drop/: kept

    // Restart.
    const next = batchIncarnation(w);
    await next.scanCaseDrops("c1");
    await next.scanCaseDrops("c1");

    const stored = await readdir(w.store.importsDir("c1"));
    for (const [i, m] of MEMBERS.entries()) {
      expect(stored.filter((f) => f.endsWith(`_${m}`))).toEqual([`000${i + 1}_${m}`]);
      expect(w.announced.filter((h) => h === sha(bodies[i]))).toHaveLength(1);
    }
    expect(await readdir(join(w.dropDir, "_processed"))).toEqual(expect.arrayContaining(MEMBERS));
    expect(await readdir(w.dropDir)).not.toEqual(expect.arrayContaining([MEMBERS[1]]));
    // The normal path leaves no entry behind once the members have moved.
    const left = await readFile(marker, "utf8").catch(() => "");
    for (const m of MEMBERS) expect(left).not.toContain(m);
  }, 30_000);

  it("clears a member's entry when its move fails, and the retry moves it without storing it again", async () => {
    const w = await dropCrashWorld();
    const bodies = MEMBERS.map((_, i) => member(i + 1));
    for (const [i, m] of MEMBERS.entries()) await writeFile(join(w.dropDir, m), bodies[i]);

    let batches = 0;
    let moves = 0;
    const realWrite = w.store.withCaseWrite.bind(w.store);
    vi.spyOn(w.store, "withCaseWrite").mockImplementation((path: string, fn: () => Promise<unknown>) => {
      if (batches && path === w.dropDir && ++moves === 2) return Promise.reject(new Error("locked"));
      return realWrite(path, fn);
    });
    const first = batchIncarnation(w, () => batches++);
    await first.scanCaseDrops("c1"); // settle pass
    await first.scanCaseDrops("c1");
    vi.restoreAllMocks();
    expect(await readdir(w.dropDir)).toContain(MEMBERS[1]); // the failed move left it in drop/
    const left = await readFile(join(w.store.stateDir("c1"), "drop-inflight.json"), "utf8").catch(() => "");
    for (const m of MEMBERS) expect(left).not.toContain(m);

    await first.scanCaseDrops("c1");
    await first.scanCaseDrops("c1");
    const stored = await readdir(w.store.importsDir("c1"));
    for (const [i, m] of MEMBERS.entries()) {
      expect(stored.filter((f) => f.endsWith(`_${m}`))).toEqual([`000${i + 1}_${m}`]);
      expect(w.announced.filter((h) => h === sha(bodies[i]))).toHaveLength(1);
    }
    expect(await readdir(join(w.dropDir, "_processed"))).toEqual(expect.arrayContaining(MEMBERS));
  }, 30_000);
});
