import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseSqliteWorkerPool } from "../../src/analysis/caseSqliteWorkerPool.js";

// #3578: a save submitted while a restore is held stays the last write a later read waits for. The
// restore used to record itself as the file's last write only when it dispatched, replacing the save
// queued behind it, so a read submitted during the restore could be answered before the save landed.

// Flags shared with the stand-in worker. The writer gates the restore and the save on flags the test
// raises, so the order is controlled, not timed. A reader answers whether the save has landed.
const RESTORE_STARTED = 0;
const RELEASE_RESTORE = 1;
const RELEASE_SAVE = 2;
const SAVED = 3;
const GATE_TIMEOUT_MS = 10_000;

const GATED = `
const { parentPort } = require("node:worker_threads");
const wait = (f, i) => { while (Atomics.load(f, i) === 0) Atomics.wait(f, i, 0, ${GATE_TIMEOUT_MS}); };
parentPort.on("message", (m) => {
  const f = m.flags ? new Int32Array(m.flags) : null;
  if (f && m.op === "restoreDatabase") {
    Atomics.store(f, ${RESTORE_STARTED}, 1);
    wait(f, ${RELEASE_RESTORE});
    if (m.fail) return parentPort.postMessage({ requestId: m.requestId, error: { name: "Error", message: "restore failed" } });
  }
  if (f && m.op === "saveState") {
    wait(f, ${RELEASE_SAVE});
    Atomics.store(f, ${SAVED}, 1);
  }
  const value = f && m.op === "loadState" ? Atomics.load(f, ${SAVED}) : true;
  parentPort.postMessage({ requestId: m.requestId, value });
});
`;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function raise(flags: Int32Array, index: number): void {
  Atomics.store(flags, index, 1);
  Atomics.notify(flags, index);
}

async function until(flags: Int32Array, index: number): Promise<void> {
  const deadline = Date.now() + GATE_TIMEOUT_MS;
  while (Atomics.load(flags, index) === 0) {
    if (Date.now() > deadline) throw new Error(`flag ${index} never raised`);
    await sleep(2);
  }
}

type Lane = { request: (message: Record<string, unknown>) => Promise<unknown> };

// Records, on the main thread, every read the pool posts to a reader thread, so a test can see that
// a read has not been posted yet without depending on how fast the reader thread runs.
function recordReadPosts(pool: CaseSqliteWorkerPool): string[] {
  const posted: string[] = [];
  const lanes = pool as unknown as { readers: Lane[]; quickReader: Lane };
  for (const lane of [...lanes.readers, lanes.quickReader]) {
    const original = lane.request.bind(lane);
    lane.request = (message) => {
      posted.push(`${String(message.op)} ${String(message.dbPath)}`);
      return original(message);
    };
  }
  return posted;
}

async function setup(): Promise<{
  pool: CaseSqliteWorkerPool;
  db: string;
  flags: Int32Array;
  sab: SharedArrayBuffer;
  posted: string[];
}> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-restore-tail-"));
  const db = join(dir, "investigation.sqlite");
  const pool = new CaseSqliteWorkerPool(GATED);
  // Start the writer and a reader first, so thread start-up never decides the order under test.
  await pool.request({ op: "saveState", dbPath: join(dir, "warm.sqlite") });
  await pool.request({ op: "loadState", dbPath: join(dir, "warm.sqlite") });
  const sab = new SharedArrayBuffer(4 * Int32Array.BYTES_PER_ELEMENT);
  return { pool, db, flags: new Int32Array(sab), sab, posted: recordReadPosts(pool) };
}

// Called once the restore has settled while the save is still gated in the writer. A timer turn
// drains every continuation the pool has ready; the read must not have been posted to a reader yet.
// Then the save is released and the read must be posted and see it.
async function expectReadWaitsForSave(
  read: Promise<number>,
  flags: Int32Array,
  posted: string[],
  db: string,
): Promise<void> {
  await sleep(20);
  try {
    expect(posted).not.toContain(`loadState ${db}`);
  } finally {
    raise(flags, RELEASE_SAVE);
  }
  expect(await read).toBe(1);
  expect(posted).toContain(`loadState ${db}`);
}

describe("CaseSqliteWorkerPool restore then save then read (#3578)", () => {
  it("a read submitted while the restore runs waits for the save queued behind it", async () => {
    const { pool, db, flags, sab, posted } = await setup();
    try {
      const restore = pool.request({
        op: "restoreDatabase",
        sourcePath: `${db}.src`,
        targetPath: db,
        flags: sab,
      });
      const save = pool.request({ op: "saveState", dbPath: db, flags: sab }); // nobody awaits it yet
      await until(flags, RESTORE_STARTED);
      const read = pool.request<number>({ op: "loadState", dbPath: db, flags: sab });
      raise(flags, RELEASE_RESTORE);
      await restore;
      await expectReadWaitsForSave(read, flags, posted, db);
      await save;
    } finally {
      raise(flags, RELEASE_RESTORE);
      raise(flags, RELEASE_SAVE);
    }
  });

  it("a failed restore still leaves the queued save as the write the read waits for", async () => {
    const { pool, db, flags, sab, posted } = await setup();
    try {
      const restore = pool.request({
        op: "restoreDatabase",
        sourcePath: `${db}.src`,
        targetPath: db,
        fail: true,
        flags: sab,
      });
      const save = pool.request({ op: "saveState", dbPath: db, flags: sab });
      await until(flags, RESTORE_STARTED);
      const read = pool.request<number>({ op: "loadState", dbPath: db, flags: sab });
      raise(flags, RELEASE_RESTORE);
      await expect(restore).rejects.toThrow("restore failed");
      await expectReadWaitsForSave(read, flags, posted, db);
      await save;
    } finally {
      raise(flags, RELEASE_RESTORE);
      raise(flags, RELEASE_SAVE);
    }
  });

  it("a read submitted before the restore dispatches still waits for the save", async () => {
    const { pool, db, flags, sab, posted } = await setup();
    try {
      const restore = pool.request({
        op: "restoreDatabase",
        sourcePath: `${db}.src`,
        targetPath: db,
        flags: sab,
      });
      const save = pool.request({ op: "saveState", dbPath: db, flags: sab });
      const read = pool.request<number>({ op: "loadState", dbPath: db, flags: sab });
      await until(flags, RESTORE_STARTED);
      raise(flags, RELEASE_RESTORE);
      await restore;
      await expectReadWaitsForSave(read, flags, posted, db);
      await save;
    } finally {
      raise(flags, RELEASE_RESTORE);
      raise(flags, RELEASE_SAVE);
    }
  });

  it("a read with no later write is answered only after the restore settles", async () => {
    const { pool, db, flags, sab } = await setup();
    try {
      let restored = false;
      const restore = pool
        .request({ op: "restoreDatabase", sourcePath: `${db}.src`, targetPath: db, flags: sab })
        .then(() => (restored = true));
      await until(flags, RESTORE_STARTED);
      const read = pool.request<number>({ op: "loadState", dbPath: db, flags: sab }).then(() => restored);
      await sleep(100);
      raise(flags, RELEASE_RESTORE);
      await restore;
      expect(await read).toBe(true);
    } finally {
      raise(flags, RELEASE_RESTORE);
    }
  });
});
