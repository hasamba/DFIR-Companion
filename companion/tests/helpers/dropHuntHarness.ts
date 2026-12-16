/**
 * Shared wiring for the hunt-export drop tests (#2714): a real CaseStore and drop folder, the real
 * import-kind detection, and a recording ingest stub. Synthetic data only.
 */
import type { ImportHostInput } from "../../src/routes/context.js";
import { vi } from "vitest";
import { mkdtemp, readdir, readFile, stat, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import type { NotificationEvent } from "../../src/analysis/notifications.js";
import type { JobManager } from "../../src/analysis/jobManager.js";
import type { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { detectImportWithCustomEx } from "../../src/analysis/importDecision.js";
import { createDropFolder, dropDirOf, type DropFolder } from "../../src/composition/dropFolder.js";
import { rowKeysOf } from "./huntExportFixture.js";
import { pollFor } from "./poll.js";

export interface IngestCall {
  kind: string;
  name: string;
  text: string;
  host: string | undefined;
}

export interface Harness {
  store: CaseStore;
  dropDir: string;
  calls: IngestCall[];
  /** Make the next ingest of a file with this basename throw. */
  failOn: Set<string>;
  /** After N successful calls, the next ingest never settles — the process "dies" mid-import. */
  hangAfter: number | null;
  /** Called after each successful ingest call, with the number of calls so far. */
  onIngest: ((n: number) => Promise<void> | void) | null;
  drops: DropFolder;
  /** The Jobs manager the sweep reports to, when the test passed one (#2742). */
  jobManager?: JobManager;
  sweep(): Promise<void>;
  /** Start a sweep and abandon it once ingest hangs (the crash), without awaiting it. */
  sweepUntilHang(): Promise<void>;
  /** A new drop folder over the same case dir — what a restart sees (no in-memory state). */
  restart(): void;
  rowKeys(): string[];
  /** A whole-read ceiling below the cap (#2813); absent → the real one. */
  dropWholeReadSafeBytes?: number;
  /** Every notification the sweep sent (#2982: the "import finished" message). */
  notified: NotificationEvent[];
  /** Streamed (from-disk) imports are recorded in `calls` too, not refused (#3594). */
  diskIngest?: boolean;
  /** The free disk space the sweep sees (#3673); undefined → unknown, so only the size bounds apply. */
  freeBytes?: number;
  /** Every folder the sweep measured free space for (#3673). */
  probed: string[];
  /** The case's activity log, when the test passed one (#3368). */
  activity?: ActivityLogStore;
}

export async function makeHarness(
  opts: {
    dropMaxBytes?: number;
    jobManager?: JobManager;
    dropWholeReadSafeBytes?: number;
    activity?: ActivityLogStore;
    /** Record streamed (from-disk) imports in `calls` instead of refusing them (#3594). */
    diskIngest?: boolean;
  } = {},
): Promise<Harness> {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-hunt-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const dropDir = dropDirOf(store, "c1");
  await mkdir(dropDir, { recursive: true });
  if (opts.dropMaxBytes) process.env.DFIR_DROP_MAX_BYTES = String(opts.dropMaxBytes);
  else delete process.env.DFIR_DROP_MAX_BYTES;
  const h: Harness = {
    store,
    dropDir,
    calls: [],
    probed: [],
    failOn: new Set(),
    hangAfter: null,
    onIngest: null,
    notified: [],
    drops: undefined as unknown as DropFolder,
    ...(opts.jobManager ? { jobManager: opts.jobManager } : {}),
    ...(opts.activity ? { activity: opts.activity } : {}),
    ...(opts.dropWholeReadSafeBytes ? { dropWholeReadSafeBytes: opts.dropWholeReadSafeBytes } : {}),
    ...(opts.diskIngest ? { diskIngest: true } : {}),
    sweep: async () => {
      await h.drops.scanCaseDrops("c1");
    },
    sweepUntilHang: async () => {
      void h.drops.scanCaseDrops("c1");
      await pollFor("ingest to hang (the simulated crash)", async () => (h.hangAfter === null ? true : null));
    },
    restart: () => {
      h.drops = build(h);
    },
    rowKeys: () => h.calls.flatMap((c) => rowKeysOf(c.name, c.text, c.host)).sort(),
  };
  h.drops = build(h);
  return h;
}

function build(h: Harness): DropFolder {
  const ingestStreamed = vi.fn(
    async (
      _caseId: string,
      kind: string,
      text: string,
      name: string,
      _min?: undefined,
      _prov?: undefined,
      host?: ImportHostInput, // a hunt member's host is always a declared string
    ) => {
      if (h.hangAfter !== null && h.calls.length >= h.hangAfter) {
        h.hangAfter = null;
        return new Promise<never>(() => undefined); // abandoned with the "dead" process
      }
      if (h.failOn.has(name)) throw new Error(`synthetic parse failure in ${name}`);
      h.calls.push({ kind, name, text, host: typeof host === "string" ? host : undefined });
      await h.onIngest?.(h.calls.length);
      // Each ingest settles one event; a name holding "high" grades it High (#2982).
      const highCritical = /high/i.test(name) ? 1 : 0;
      const counts = { added: 1, highCritical, iocsAdded: 0 };
      return { storedName: "s", addedEvents: 1, addedIocs: 0, analyzed: true, counts };
    },
  );
  const refuse = (): never => {
    throw new Error("not expected");
  };
  return createDropFolder({
    store: h.store,
    options: {
      dropStatusStore: new DropStatusStore(h.store),
      ...(h.jobManager ? { jobManager: h.jobManager } : {}),
      ...(h.activity ? { activityLogStore: h.activity } : {}),
    },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: (e) => void h.notified.push(e),
    resolveImportKind: (filename, text, debug) => {
      const r = detectImportWithCustomEx(filename, text, new Map(), "builtin-first");
      debug?.detected(r.kind, { confident: r.confident, decision: r.decision });
      return r.kind;
    },
    ingestStreamed,
    ingestMacLoginItemBinary: refuse,
    ingestDiskFile: h.diskIngest
      ? async (_caseId, kind, handle, name, host) => {
          h.calls.push({ kind, name, text: (await handle.readFile()).toString("utf8"), host });
          return { storedName: "s", addedEvents: 1, addedIocs: 0, disclosure: [] };
        }
      : refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
    ...(h.dropWholeReadSafeBytes ? { dropWholeReadSafeBytes: h.dropWholeReadSafeBytes } : {}),
    // #3673: read per call, so a test can free space between sweeps.
    dropDiskLimits: { freeSpace: async (dir: string) => (h.probed.push(dir), h.freeBytes) },
  });
}

/** Every file under `dir`, relative and `/`-separated. */
export async function listFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  const walk = async (d: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = join(d, e.name);
      if (e.isDirectory()) await walk(full);
      else out.push(relative(dir, full).replace(/\\/g, "/"));
    }
  };
  await walk(dir);
  return out.sort();
}

export async function dropLog(dropDir: string): Promise<string> {
  return readFile(join(dropDir, "drop-log.txt"), "utf8").catch(() => "");
}

export async function writeBuffer(path: string, data: Buffer): Promise<void> {
  await writeFile(path, data);
}

export async function exists(path: string): Promise<boolean> {
  return stat(path).then(
    () => true,
    () => false,
  );
}
