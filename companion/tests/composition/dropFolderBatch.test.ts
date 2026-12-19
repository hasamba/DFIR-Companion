import { describe, expect, it, vi } from "vitest";
import { mkdir, mkdtemp, readFile, readdir, stat, writeFile } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import type { FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { createDropFolder, dropDirOf, type DropFolderDeps } from "../../src/composition/dropFolder.js";
import type {
  DiskBatchIngest,
  DiskBatchResult,
  DropBatchRequest,
} from "../../src/composition/importIngestBatch.js";
import { ImportLock } from "../../src/analysis/importLock.js";

// #2540 — the sweep side of a drop-folder batch: the ready files in relpath order, small gzip
// CloudTrail files handed to the batch, everything else on its own in place; and every file still
// gets its own move and its own drop-log line, and one Jobs-row tick.

const ct = (i: number): Buffer =>
  gzipSync(
    JSON.stringify({ Records: [{ eventVersion: "1.08", eventID: `id-${i}`, eventName: "ListUsers" }] }),
  );

function resolveImportKind(_name: string, text: string): string {
  if (text.startsWith('{"Records"')) return "aws";
  if (text.includes('"ActionType"')) return "mdehunting";
  if (/sshd\[/.test(text)) return "syslog";
  return "unknown";
}

type BatchBehaviour = (req: DropBatchRequest) => DiskBatchResult;

async function seed(
  files: Record<string, Buffer | string>,
  behaviour: BatchBehaviour,
  opts: {
    text?: boolean;
    before?: (store: CaseStore, dropDir: string) => Promise<void>;
    /** The case's import lock the text batch takes, as importIngestTextBatch.ts does (#3685). */
    lock?: ImportLock;
    /** Runs while the text batch is queued on the lock, before its section is granted (#3685). */
    whileQueued?: () => Promise<void>;
    /** A one-by-one text import of this file throws (#3715). */
    soloThrows?: string;
    /** Every Jobs-row tick throws (#3715). */
    progressThrows?: boolean;
  } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-batch-sweep-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const dropDir = dropDirOf(store, "c1");
  for (const [rel, body] of Object.entries(files)) {
    await mkdir(join(dropDir, rel, ".."), { recursive: true });
    await writeFile(join(dropDir, rel), body);
  }
  await opts.before?.(store, dropDir);
  const order: string[] = [];
  const textLock = opts.lock ?? new ImportLock();
  const batches: DropBatchRequest[] = [];
  const dropBatch: DiskBatchIngest = {
    ingestDiskBatch: vi.fn(async (caseId: string, req: DropBatchRequest, onFileDone: (r: string) => void) => {
      batches.push(req);
      // Like the real disk batch: its work runs inside the case's import section (#3895).
      return textLock.runSized(caseId, { incomingBytes: req.bytes }, async () => {
        const r = behaviour(req);
        for (const x of r.results) {
          order.push(`batch:${x.relpath}`);
          onFileDone(x.relpath);
        }
        return r;
      });
    }),
    recoverDropBatch: vi.fn(async () => {}),
    ...(opts.text
      ? {
          ingestTextBatch: vi.fn(
            async (caseId: string, req: DropBatchRequest, onFileDone: (r: string) => void) => {
              batches.push(req);
              // Like the real text batch: its work runs inside the case's import section, and a
              // section that is refused (the memory guard) hands every file back (#3685).
              const section = textLock
                .runSized(caseId, { incomingBytes: req.bytes }, async () => {
                  const r = behaviour(req);
                  for (const x of r.results) {
                    order.push(`text:${x.relpath}`);
                    onFileDone(x.relpath);
                  }
                  return r;
                })
                .catch((): DiskBatchResult => ({ results: [], rest: req.files, stop: "fallback" }));
              await opts.whileQueued?.();
              return section;
            },
          ),
        }
      : {}),
  };
  const ingestDiskFile: DropFolderDeps["ingestDiskFile"] = vi.fn(
    async (_c: string, _k: string, _h: FileHandle, name: string) => {
      order.push(`solo:${name}`);
      return { storedName: `x_${name}`, addedEvents: 0, addedIocs: 0, disclosure: [] };
    },
  );
  const refuse = (): never => {
    throw new Error("not expected");
  };
  const jobManager = new JobManager({ perCaseConcurrency: 1 });
  const progress = vi.spyOn(jobManager, "progress");
  if (opts.progressThrows)
    progress.mockImplementation(() => {
      throw new Error("jobs row gone");
    });
  const dropStatusStore = new DropStatusStore(store);
  const drops = createDropFolder({
    store,
    options: { dropStatusStore, jobManager },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: () => {},
    resolveImportKind,
    ingestStreamed: vi.fn(async (_c: string, _k: string, _t: string, name: string) => {
      order.push(`solo:${name}`);
      if (name === opts.soloThrows) throw new Error("case store unavailable");
      return { storedName: name, addedEvents: 0, addedIocs: 0, analyzed: true };
    }),
    ingestDiskFile,
    dropBatch,
    ingestMacLoginItemBinary: refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
  });
  await drops.scanCaseDrops("c1");
  await drops.scanCaseDrops("c1");
  const log = await readFile(join(dropDir, "drop-log.txt"), "utf8").catch(() => "");
  const ls = (d: string) => readdir(join(dropDir, d)).catch(() => [] as string[]);
  return {
    order,
    batches,
    dropBatch,
    log,
    processed: await ls("_processed"),
    failed: await ls("_failed"),
    progress,
  };
}

const allOk: BatchBehaviour = (req) => ({
  results: req.files.map((f) => ({ relpath: f.relpath, ok: true })),
  rest: [],
});

describe("drop folder hands runs of small CloudTrail gzip files to a batch (#2540)", () => {
  it("imports in relpath order: a non-batchable file keeps its place between two batches", async () => {
    const s = await seed(
      {
        "a1.json.gz": ct(1),
        "a2.json.gz": ct(2),
        "b.log": "Oct 1 10:00:00 h sshd[1]: x\n",
        "c1.json.gz": ct(3),
        "c2.json.gz": ct(4),
      },
      allOk,
    );
    expect(s.order).toEqual([
      "batch:a1.json.gz",
      "batch:a2.json.gz",
      "solo:b.log",
      "batch:c1.json.gz",
      "batch:c2.json.gz",
    ]);
    expect(s.batches.map((b) => b.files.map((f) => f.relpath))).toEqual([
      ["a1.json.gz", "a2.json.gz"],
      ["c1.json.gz", "c2.json.gz"],
    ]);
    expect(s.processed.sort()).toEqual(["a1.json.gz", "a2.json.gz", "b.log", "c1.json.gz", "c2.json.gz"]);
    // One drop-log line per file, and one Jobs-row tick per file (files done / total).
    for (const f of ["a1.json.gz", "a2.json.gz", "b.log", "c1.json.gz", "c2.json.gz"])
      expect(s.log).toContain(f);
    expect(s.progress.mock.calls.map((c) => [c[1], c[2]])).toEqual([
      [1, 5],
      [2, 5],
      [3, 5],
      [4, 5],
      [5, 5],
    ]);
    expect(s.dropBatch.recoverDropBatch).toHaveBeenCalled();
  });

  it("a file the batch failed goes to _failed alone, with its own FAILED line", async () => {
    const s = await seed({ "a.json.gz": ct(1), "b.json.gz": ct(2), "c.json.gz": ct(3) }, (req) => ({
      results: req.files.map((f) =>
        f.relpath === "b.json.gz"
          ? { relpath: f.relpath, ok: false, reason: "unexpected end of file" }
          : { relpath: f.relpath, ok: true },
      ),
      rest: [],
    }));
    expect(s.processed.sort()).toEqual(["a.json.gz", "c.json.gz"]);
    expect(s.failed).toEqual(["b.json.gz"]);
    expect(s.log).toMatch(/FAILED.*b\.json\.gz.*unexpected end of file/);
  });

  it("a batch that could not start hands its files to today's one-by-one path", async () => {
    const s = await seed({ "a.json.gz": ct(1), "b.json.gz": ct(2) }, (req) => ({
      results: [],
      rest: req.files,
      stop: "fallback",
    }));
    // Solo files run DROP_CONCURRENCY at a time, so their start order is not fixed (Windows CI saw b before a).
    expect([...s.order].sort()).toEqual(["solo:a.json.gz", "solo:b.json.gz"]);
    expect(s.processed.sort()).toEqual(["a.json.gz", "b.json.gz"]);
  });

  it("a batch that throws mid-sweep leaves its files for the next sweep; earlier files keep their lines", async () => {
    let call = 0;
    const s = await seed(
      {
        "a1.json.gz": ct(1),
        "a2.json.gz": ct(2),
        "b.log": "Oct 1 10:00:00 h sshd[1]: x\n",
        "c1.json.gz": ct(3),
        "c2.json.gz": ct(4),
      },
      (req) => {
        if (++call === 2) throw new Error("case store unavailable");
        return allOk(req);
      },
    );
    expect(s.processed.sort()).toEqual(["a1.json.gz", "a2.json.gz", "b.log"]);
    for (const f of ["a1.json.gz", "a2.json.gz", "b.log"]) expect(s.log).toContain(f);
    expect(s.log).not.toContain("c1.json.gz");
    expect(s.failed).toEqual([]);
  });

  it("a file that no longer fits runs on its own in place, and the rest is batched again", async () => {
    let call = 0;
    const s = await seed(
      { "a.json.gz": ct(1), "b.json.gz": ct(2), "c.json.gz": ct(3), "d.json.gz": ct(4) },
      (req) => {
        call++;
        if (call > 1) return allOk(req);
        return { results: [{ relpath: "a.json.gz", ok: true }], rest: req.files.slice(1), stop: "mismatch" };
      },
    );
    expect(s.order).toEqual(["batch:a.json.gz", "solo:b.json.gz", "batch:c.json.gz", "batch:d.json.gz"]);
  });
});

const mde = (i: number): string =>
  JSON.stringify({ Timestamp: "2026-01-01T00:00:00Z", ActionType: "LogonSuccess", DeviceName: `h${i}` }) +
  "\n";

describe("drop folder hands runs of small uncompressed text files to a text batch (#3676)", () => {
  it("a text run batches; gzip CloudTrail, an image and another kind keep their own paths and places", async () => {
    const s = await seed(
      {
        "a1.jsonl": mde(1),
        "a2.jsonl": mde(2),
        "b.log": "Oct 1 10:00:00 h sshd[1]: x\n",
        "c1.json.gz": ct(1),
        "c2.json.gz": ct(2),
        "d1.jsonl": mde(3),
        "d2.jsonl": mde(4),
        "e.png": Buffer.from([0x89, 0x50, 0x4e, 0x47]),
      },
      allOk,
      { text: true },
    );
    expect(s.order.filter((o) => !o.startsWith("solo:e.png"))).toEqual([
      "text:a1.jsonl",
      "text:a2.jsonl",
      "solo:b.log",
      "batch:c1.json.gz",
      "batch:c2.json.gz",
      "text:d1.jsonl",
      "text:d2.jsonl",
    ]);
    expect(s.batches.map((b) => b.kind)).toEqual(["mdehunting", "aws", "mdehunting"]);
    for (const f of ["a1.jsonl", "a2.jsonl", "d1.jsonl", "d2.jsonl"]) expect(s.log).toContain(f);
  });

  it("without a text batch the same files import one by one", async () => {
    const s = await seed({ "a1.jsonl": mde(1), "a2.jsonl": mde(2) }, allOk);
    expect([...s.order].sort()).toEqual(["solo:a1.jsonl", "solo:a2.jsonl"]);
  });

  it("a run with a member whose earlier import never returned imports one by one (crash-loop guard)", async () => {
    const s = await seed({ "a1.jsonl": mde(1), "a2.jsonl": mde(2), "a3.jsonl": mde(3) }, allOk, {
      text: true,
      before: async (store, dropDir) => {
        const st = await stat(join(dropDir, "a2.jsonl"));
        await mkdir(store.stateDir("c1"), { recursive: true });
        await writeFile(
          join(store.stateDir("c1"), "drop-inflight.json"),
          JSON.stringify({
            entries: [{ relpath: "a2.jsonl", size: st.size, mtimeMs: st.mtimeMs, starts: 1 }],
          }),
        );
      },
    });
    expect([...s.order].sort()).toEqual(["solo:a1.jsonl", "solo:a2.jsonl", "solo:a3.jsonl"]);
  });

  it("a gzip batch with a member whose earlier import never returned imports one by one (#3895)", async () => {
    const s = await seed({ "b1.json.gz": ct(1), "b2.json.gz": ct(2), "b3.json.gz": ct(3) }, allOk, {
      before: async (store, dropDir) => {
        const st = await stat(join(dropDir, "b2.json.gz"));
        await mkdir(store.stateDir("c1"), { recursive: true });
        await writeFile(
          join(store.stateDir("c1"), "drop-inflight.json"),
          JSON.stringify({
            entries: [{ relpath: "b2.json.gz", size: st.size, mtimeMs: st.mtimeMs, starts: 1 }],
          }),
        );
      },
    });
    expect(s.batches).toHaveLength(0);
    expect([...s.order].sort()).toEqual(["solo:b1.json.gz", "solo:b2.json.gz", "solo:b3.json.gz"]);
  });

  it("a gzip batch counts a start for each member and clears it when the batch returns (#3895)", async () => {
    let during = "";
    let stateDir = "";
    const s = await seed(
      { "b1.json.gz": ct(1), "b2.json.gz": ct(2) },
      (req) => {
        during = readFileSync(join(stateDir, "drop-inflight.json"), "utf8");
        return allOk(req);
      },
      { before: async (store) => void (stateDir = store.stateDir("c1")) },
    );
    expect(s.order).toEqual(["batch:b1.json.gz", "batch:b2.json.gz"]);
    expect(during).toContain("b1.json.gz");
    expect(during).toContain("b2.json.gz");
    expect(existsSync(join(stateDir, "drop-inflight.json"))).toBe(false);
  });

  it("a text batch that fails after it started is never started again: finished files stay imported, the rest goes one by one (#3715)", async () => {
    const s = await seed(
      { "a1.jsonl": mde(1), "a2.jsonl": mde(2), "a3.jsonl": mde(3) },
      (req) => ({
        results: [{ relpath: req.files[0].relpath, ok: true }],
        rest: req.files.slice(1),
        stop: "failed",
        failure: "disk full",
      }),
      { text: true, soloThrows: "a3.jsonl" },
    );
    // Two sweeps ran: the batch started once, its finished file was never imported again.
    expect(s.batches).toHaveLength(1);
    expect(s.order.filter((o) => o.endsWith("a1.jsonl"))).toEqual(["text:a1.jsonl"]);
    expect([...s.order].sort()).toEqual(["solo:a2.jsonl", "solo:a3.jsonl", "text:a1.jsonl"]);
    expect(s.processed.sort()).toEqual(["a1.jsonl", "a2.jsonl"]);
    expect(s.failed).toEqual(["a3.jsonl"]);
    expect(s.log).toMatch(/FAILED.*a3\.jsonl.*case store unavailable/);
  });

  it("a Jobs-row tick that keeps throwing ends neither the batch nor the one-by-one files after it (#3715)", async () => {
    const files = Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`a${i}.jsonl`, mde(i)]));
    const s = await seed(
      files,
      (req) => ({
        results: [{ relpath: req.files[0].relpath, ok: true }],
        rest: req.files.slice(1),
        stop: "failed",
        failure: "disk full",
      }),
      { text: true, progressThrows: true },
    );
    expect(s.batches).toHaveLength(1);
    expect(s.processed.sort()).toEqual(Object.keys(files).sort());
    expect(s.failed).toEqual([]);
  });

  it("a text batch counts a start for each member and clears it when the batch returns", async () => {
    let during = "";
    let stateDir = "";
    const s = await seed(
      { "a1.jsonl": mde(1), "a2.jsonl": mde(2) },
      (req) => {
        during = readFileSync(join(stateDir, "drop-inflight.json"), "utf8");
        return allOk(req);
      },
      { text: true, before: async (store) => void (stateDir = store.stateDir("c1")) },
    );
    expect(existsSync(join(stateDir, "drop-inflight.json"))).toBe(false);
    expect(s.order).toEqual(["text:a1.jsonl", "text:a2.jsonl"]);
    expect(during).toContain("a1.jsonl");
    expect(during).toContain("a2.jsonl");
  });

  // #3685: a batch queued behind another import is not blamed if that import kills the server.
  it("a text batch queued behind another import counts no start until its section is granted", async () => {
    const lock = new ImportLock();
    let stateDir = "";
    let queued: string | null = "";
    let granted = "";
    const marker = (): string | null => {
      try {
        return readFileSync(join(stateDir, "drop-inflight.json"), "utf8");
      } catch {
        return null;
      }
    };
    let release: (() => void) | undefined;
    const s = await seed(
      { "a1.jsonl": mde(1), "a2.jsonl": mde(2) },
      (req) => {
        granted = marker() ?? "";
        return allOk(req);
      },
      {
        text: true,
        lock,
        before: async (store) => {
          stateDir = store.stateDir("c1");
          release = await lock.acquire("c1"); // an unrelated import holds the section
        },
        whileQueued: async () => {
          if (!release) return;
          await new Promise((r) => setTimeout(r, 20));
          queued = marker();
          release();
          release = undefined;
        },
      },
    );
    expect(queued).toBeNull();
    expect(granted).toContain("a1.jsonl");
    expect(granted).toContain("a2.jsonl");
    expect(s.order).toEqual(["text:a1.jsonl", "text:a2.jsonl"]);
    expect(existsSync(join(stateDir, "drop-inflight.json"))).toBe(false);
  });

  it("a text batch the memory guard refuses counts no start and its files import one by one", async () => {
    const lock = new ImportLock({
      admit: async () => {
        throw new Error("not enough memory");
      },
    });
    let stateDir = "";
    let afterRefusal: boolean | null = null;
    const s = await seed({ "a1.jsonl": mde(1), "a2.jsonl": mde(2) }, allOk, {
      text: true,
      lock,
      before: async (store) => void (stateDir = store.stateDir("c1")),
      whileQueued: async () => {
        await new Promise((r) => setTimeout(r, 20));
        afterRefusal = existsSync(join(stateDir, "drop-inflight.json"));
      },
    });
    expect(afterRefusal).toBe(false);
    expect([...s.order].sort()).toEqual(["solo:a1.jsonl", "solo:a2.jsonl"]);
  });
});
