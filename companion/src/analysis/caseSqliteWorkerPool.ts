import { Worker } from "node:worker_threads";
import { loadDatabaseSync } from "./sqliteRuntime.js";
import { beginCaseWrite } from "../storage/caseIncarnation.js";
import { isQuickRead } from "./caseSqliteQuickReads.js";

// #1454: the main-thread client for the case SQLite worker source in caseSqliteWorker.ts.
//
// One writer thread keeps every write in FIFO order, exactly as before. Reads go to a small pool of
// read-only threads so a dashboard poll never queues behind an import's write batches — that queue
// is what froze every panel for minutes. Three rules keep the split as safe as the single thread:
//
//  1. Read-after-write. A read captures the last write posted for the same database file (the
//     "writer tail") and waits for it before it is posted. A read therefore waits for at most the
//     one write in flight, never the queue, and it still sees a write nobody awaited.
//  2. Initialisation is the writer's. A reader opens read-only and runs no schema DDL. When it
//     finds a file the writer has not initialised — a restore, an imported archive, a pre-WAL case
//     — it answers DFIR_SQLITE_NEEDS_INIT; the pool then asks the writer to open and close the file
//     once (`ensureDatabase`: schema, user_version, WAL conversion) and retries the read once.
//  3. Exclusive ops drain the readers and hold everything posted after them. `restoreDatabase`
//     renames a file over the live database: it waits for every read in flight to settle, holds
//     every read AND write posted after it (a later write must land in the restored file, as it
//     did in FIFO order, never in the file about to be replaced), runs on the writer, then
//     releases — in `finally`, so a failure cannot leave the pool blocked.
//
// The pool size is a constant, not a setting: nothing an analyst could tune.
//
// #3558: plus one reader reserved for short, bounded reads (caseSqliteQuickReads.ts), so a tag list
// or a status check never queues behind two whole-case loads or super-timeline searches. Heavy reads
// never use it: they keep exactly READ_WORKER_COUNT threads, so their concurrency is unchanged.
const READ_WORKER_COUNT = 2;

export const READ_OPS: ReadonlySet<string> = new Set([
  "stateExists",
  "loadState",
  "loadEventAliases", // #2059: the lineage alone (caseSqliteWorker.ts)
  "queryEntities",
  "hasEntityIds",
  "entityCounts",
  "queryAuthObservationsWindow",
  "authObservationsPage", // #2301: caseSqliteWorkerSignIns.ts
  "signInPendingBatches", // #4063
  "personSignInPage", // #4386: caseSqliteWorkerPersonSignIns.ts
  "personSignInCount",
  "personSignInStamp", // #4427
  "personSignInMarks",
  "cloudMembersPage", // #2301: an aggregated event's source records
  "cloudBatchesForLabels", // #2301: the ledger batches an undo checkpoint claims
  "cloudInactiveBatches", // #2301: the batches an Undo forgot
  "scanSuper",
  "hostEvidencePage", // the host-scope scan's slim rows (superTimelineHostScan.ts)
  "querySuper",
  "pageSuperWindow", // #3345: the second look's lean window read
  "getSuperMany",
  "listSuperProtected",
  "superMeta",
  "superOriginCounts", // #2217: the Sigma coverage card's per-origin row counts
  "superMigrateNeeded", // #2129: asked before migrateSuper, so a settled case's reads stay reads
  "iocCandidatesRead", // #2131: answers needsIndex; the writer iocCandidates runs only then
  "iocProvenanceGradedPage", // #3503: the Low+ rows the provenance badge reads, a page at a time (#3660)
  "iocChainRowsRead", // #3528: one IOC's shown chain rows; the writer iocChainRows runs only on needsIndex
  "eventIocTextState", // #3456: asked before ensureEventIocText, so a current case stays read-only
  "eventHuntFieldsState", // #3470: same handshake for the Hunt host/source entries
  "iocLinkedIds", // #3460: the events case IOCs were extracted from, for a Hunt `ioc=` recheck
  "iocLinkedPage", // #3460: one page of those events, by ordinal
  // #3660: the paged whole-case read (caseSqliteWorkerLoadState.ts), pinned by withReadSession
  "loadStateOpen",
  "loadStatePage",
  "loadStateClose",
  "loadStateSessions",
  // #1874: the targeted row reads (caseSqliteWorkerRows.ts)
  "forensicOutline",
  "entityRows",
  "forensicRowsOutsideSeverities",
  "forensicRowsGradePending", // #2891: start-up recovery's query (analysis/gradeMark.ts)
  "distinctHosts",
  "forensicHostsInOrder",
  "forensicGate", // #4385: caseSqliteWorkerRows.ts
  "forensicDigest", // #4385: its own reader, see runRead
  "forensicFindingLinks", // #3832: forensic row ids + finding links, for the auto-finding follow pass
  "forensicLogonRows", // #3546: the network-identity duplicate check's logon rows
  // #1874: the tag list (caseSqliteWorkerTags.ts); it asks the writer to migrate tags.json first when needed
  "tagsList",
  "tagsQuery", // #2059: analyst-only list, tagger page, tagger tags of named rows
]);
// Ops that replace the database file underneath any open connection.
const EXCLUSIVE_OPS = new Set(["restoreDatabase"]);

type NeedsIndex = { needsIndex: true; buildOps?: unknown };

function isNeedsIndex(value: unknown): value is NeedsIndex {
  return (
    typeof value === "object" && value !== null && (value as { needsIndex?: unknown }).needsIndex === true
  );
}
const NEEDS_INIT = "DFIR_SQLITE_NEEDS_INIT";
/** #3660: a read session's thread or its worker-side session is gone. */
export const SESSION_LOST = "DFIR_SQLITE_SESSION_LOST";

function sessionLost(): Error {
  const error = new Error("the case database reader restarted during a read session");
  (error as NodeJS.ErrnoException).code = SESSION_LOST;
  return error;
}

/** #3660: the ops of one read session, all on the same reader thread (withReadSession). */
export interface ReadSession {
  request<T>(message: WorkerMessage): Promise<T>;
}

type WorkerRole = "read" | "write";
type WorkerMessage = Record<string, unknown>;

interface WorkerError {
  name: string;
  message: string;
  code?: string;
  stack?: string;
}

interface WorkerReply<T> {
  requestId: number;
  value?: T;
  error?: WorkerError;
}

type PendingRequest = {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
};

const settle = (): undefined => undefined;

// One thread and its in-flight requests. Lazily started, unref'd when idle so it never holds the
// process open, restarted by the next request after an exit.
class WorkerLane {
  private worker: Worker | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRequest>();
  /** #3660: bumped each time a thread starts, so a session knows its thread is gone. */
  generation = 0;
  /** #3660: read sessions pinned to this lane, open now. */
  sessions = 0;

  constructor(
    private readonly source: string,
    private readonly role: WorkerRole,
  ) {}

  get pendingCount(): number {
    return this.pending.size;
  }

  /** The current thread's generation, starting a thread if there is none. */
  start(): number {
    this.ensureWorker();
    return this.generation;
  }

  request<T>(message: WorkerMessage): Promise<T> {
    const worker = this.ensureWorker();
    const id = this.nextId++;
    worker.ref();
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
      });
      worker.postMessage({ ...message, requestId: id });
    });
  }

  private ensureWorker(): Worker {
    if (this.worker) return this.worker;
    // Validate through the shared runtime accessor before constructing the worker. This keeps the
    // startup error actionable and preserves the bundler/SEA-safe node:sqlite loading seam.
    loadDatabaseSync();
    const worker = new Worker(this.source, { eval: true, workerData: { role: this.role } });
    this.generation++;
    worker.on("message", (reply: WorkerReply<unknown>) => this.onReply(reply));
    worker.on("error", (error) => {
      this.generation++;
      this.failAll(error);
    });
    worker.on("exit", (code) => {
      this.generation++;
      if (code !== 0) this.failAll(new Error(`SQLite ${this.role} worker exited with code ${code}`));
      this.worker = null;
    });
    worker.unref();
    this.worker = worker;
    return worker;
  }

  private onReply(reply: WorkerReply<unknown>): void {
    const pending = this.pending.get(reply.requestId);
    if (!pending) return;
    this.pending.delete(reply.requestId);
    if (reply.error) {
      const error = new Error(reply.error.message);
      error.name = reply.error.name;
      if (reply.error.code) (error as NodeJS.ErrnoException).code = reply.error.code;
      if (reply.error.stack) error.stack = reply.error.stack;
      pending.reject(error);
    } else {
      pending.resolve(reply.value);
    }
    if (this.pending.size === 0) this.worker?.unref();
  }

  private failAll(error: Error): void {
    for (const pending of this.pending.values()) pending.reject(error);
    this.pending.clear();
  }
}

// #1855: every op that writes a case file is admitted by the late-write check first, synchronously
// (the writer keeps its FIFO order), and holds its admission until it settles. The worker's
// mkdirSync on open is never reached for a deleted, replaced or moved case.
function admitWrite(message: WorkerMessage): () => void {
  const releases: (() => void)[] = [];
  try {
    for (const path of [message.dbPath, message.targetPath]) {
      if (typeof path === "string" && path) releases.push(beginCaseWrite(path));
    }
  } catch (err) {
    for (const release of releases) release();
    throw err;
  }
  return () => releases.forEach((release) => release());
}

function pathKey(message: WorkerMessage): string | null {
  const path = message.dbPath ?? message.targetPath;
  return typeof path === "string" && path ? path : null;
}

export class CaseSqliteWorkerPool {
  private readonly writer: WorkerLane;
  private readonly readers: WorkerLane[];
  private readonly quickReader: WorkerLane;
  // #4385: a whole-timeline digest takes seconds; on its own thread it holds up no other read.
  private readonly digestReader: WorkerLane;
  // Per file: the last write posted (settled either way), so a later read can wait for it.
  private readonly writeTails = new Map<string, Promise<undefined>>();
  // Per file: an initialisation in flight on the writer, shared by concurrent reads that need it.
  private readonly ensuring = new Map<string, Promise<boolean>>();
  private readonly inflightReads = new Set<Promise<undefined>>();
  private exclusiveChain: Promise<unknown> = Promise.resolve();
  // Resolved while no exclusive op is pending; every read and write posted after one waits on it.
  private held: Promise<void> = Promise.resolve();
  // #2057: per file, how many writes (exclusive ops included) were SUBMITTED; plus a counter for a
  // write that names no file. Bumped before the op is posted, so a revision read while a write is
  // pending already differs from the one before it (reports/reportLiteCache.ts).
  private readonly writeSeqs = new Map<string, number>();
  private pathlessWrites = 0;

  constructor(source: string) {
    this.writer = new WorkerLane(source, "write");
    this.readers = Array.from({ length: READ_WORKER_COUNT }, () => new WorkerLane(source, "read"));
    this.quickReader = new WorkerLane(source, "read");
    this.digestReader = new WorkerLane(source, "read");
  }

  /** Writes submitted for `path` since this process started (monotonic; never moved by a read). */
  writeSequence(path: string): number {
    return this.pathlessWrites + (this.writeSeqs.get(path) ?? 0);
  }

  private bumpWriteSequence(message: WorkerMessage): void {
    const key = pathKey(message);
    if (key) this.writeSeqs.set(key, (this.writeSeqs.get(key) ?? 0) + 1);
    else this.pathlessWrites++;
  }

  /**
   * #3456: a read that answers `{ needsIndex: true }` when a lazily built index is missing or stale
   * (queryEntities for a Hunt `ioc=`). Only then is the writer asked to build it — never on every
   * read, so a current case keeps its write sequence (#2131) — and the read runs once more. The read
   * names the stale builds it needs (#3470: `buildOps`), so an unrelated index is never rebuilt.
   */
  async requestBuildingIndex<T>(message: WorkerMessage, buildOp = "ensureEventIocText"): Promise<T> {
    const first = await this.request<T | NeedsIndex>(message);
    if (!isNeedsIndex(first)) return first;
    const named = Array.isArray(first.buildOps) ? first.buildOps.filter((op) => typeof op === "string") : [];
    for (const op of named.length ? named : [buildOp]) {
      await this.request<boolean>({ op, dbPath: message.dbPath });
    }
    const retried = await this.request<T | NeedsIndex>(message);
    if (isNeedsIndex(retried)) throw new Error("The case index could not be built; try again.");
    return retried;
  }

  request<T>(message: WorkerMessage): Promise<T> {
    const op = String(message.op);
    if (READ_OPS.has(op)) return this.readRequest<T>(message);
    this.bumpWriteSequence(message);
    let release: () => void;
    try {
      release = admitWrite(message);
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
    const promise = EXCLUSIVE_OPS.has(op) ? this.exclusiveRequest<T>(message) : this.writeRequest<T>(message);
    void promise.then(release, release);
    return promise;
  }

  private writeRequest<T>(message: WorkerMessage): Promise<T> {
    // The tail is recorded now, at submission, so a read posted next waits for this write even
    // while both sit behind an exclusive op.
    const held = this.held;
    const promise = held.then(() => this.writer.request<T>(message));
    this.trackWriteTail(message, promise);
    return promise;
  }

  private trackWriteTail(message: WorkerMessage, promise: Promise<unknown>): void {
    const key = pathKey(message);
    if (!key) return;
    const tail = promise.then(settle, settle);
    this.writeTails.set(key, tail);
    void tail.then(() => {
      if (this.writeTails.get(key) === tail) this.writeTails.delete(key);
    });
  }

  private readRequest<T>(message: WorkerMessage): Promise<T> {
    // Registered synchronously, before any await, so an exclusive op that starts while this read
    // is still waiting for its tail or its initialisation drains it too.
    const run = this.runRead<T>(message);
    const tracked = run.then(settle, settle);
    this.inflightReads.add(tracked);
    void tracked.then(() => this.inflightReads.delete(tracked));
    return run;
  }

  private async runRead<T>(message: WorkerMessage): Promise<T> {
    const key = pathKey(message);
    const tail = key ? this.writeTails.get(key) : undefined;
    await this.held;
    await tail;
    // The lane is chosen at dispatch, for the retry too; everything above applies to both lanes.
    const lane = (): WorkerLane => {
      if (message.op === "forensicDigest") return this.digestReader;
      return isQuickRead(message) ? this.quickReader : this.leastBusyReader();
    };
    try {
      return await lane().request<T>(message);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== NEEDS_INIT || !key) throw error;
      await this.ensureDatabase(key);
      return await lane().request<T>(message);
    }
  }

  private leastBusyReader(): WorkerLane {
    const busy = (lane: WorkerLane): number => lane.pendingCount + lane.sessions;
    return this.readers.reduce((best, lane) => (busy(lane) < busy(best) ? lane : best));
  }

  /**
   * #3660: runs `body` with a read session pinned to ONE reader thread, so its ops can share a
   * connection the worker keeps open between them (caseSqliteWorkerLoadState.ts). The session is an
   * in-flight read from this call until `body` settles: a restore submitted meanwhile waits for it.
   * It waits for `held` and the file's write tail once, at the start; its ops then go straight to
   * its thread, never behind `held`, so a restore waiting for it cannot deadlock it. `body` must
   * close what it opened. An op after the thread was replaced rejects with DFIR_SQLITE_SESSION_LOST.
   */
  withReadSession<T>(dbPath: string, body: (session: ReadSession) => Promise<T>): Promise<T> {
    const run = this.runSession(dbPath, body);
    const tracked = run.then(settle, settle);
    this.inflightReads.add(tracked);
    void tracked.then(() => this.inflightReads.delete(tracked));
    return run;
  }

  private async runSession<T>(dbPath: string, body: (session: ReadSession) => Promise<T>): Promise<T> {
    const tail = this.writeTails.get(dbPath);
    await this.held;
    await tail;
    const lane = this.leastBusyReader();
    const generation = lane.start();
    lane.sessions++;
    // Every post checks the thread first (synchronously before it), so no op of the session, the
    // retry after initialisation included, ever reaches a replacement thread.
    const post = <R>(message: WorkerMessage): Promise<R> => {
      if (lane.generation !== generation) return Promise.reject(sessionLost());
      return lane.request<R>({ ...message, dbPath });
    };
    const request = async <R>(message: WorkerMessage): Promise<R> => {
      const op = String(message.op);
      if (!READ_OPS.has(op)) throw new Error(`a read session cannot run ${op}`);
      try {
        return await post<R>(message);
      } catch (error) {
        if (lane.generation !== generation) throw sessionLost();
        if ((error as NodeJS.ErrnoException).code !== NEEDS_INIT) throw error;
        await this.ensureDatabase(dbPath);
        return await post<R>(message);
      }
    };
    try {
      return await body({ request });
    } finally {
      lane.sessions--;
    }
  }

  // Reads are optimistic: a reader answers NEEDS_INIT for a file the writer has not initialised
  // (restored, imported, or pre-WAL), and only then does the read wait for the writer — once per
  // file, shared by every read that hit it at the same time.
  private ensureDatabase(key: string): Promise<boolean> {
    const running = this.ensuring.get(key);
    if (running) return running;
    this.bumpWriteSequence({ dbPath: key }); // it may upgrade the schema: treat it as a write
    let release: () => void;
    try {
      release = admitWrite({ dbPath: key }); // it opens the file for write (#1855)
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
    const promise = this.writer.request<boolean>({ op: "ensureDatabase", dbPath: key });
    void promise.then(release, release);
    this.ensuring.set(key, promise);
    void promise.then(settle, settle).then(() => this.ensuring.delete(key));
    return promise;
  }

  private exclusiveRequest<T>(message: WorkerMessage): Promise<T> {
    // Snapshot and hold in the same tick as the request: a read or write posted after this point
    // waits on `held`, and every read posted before it is in the snapshot — nothing slips between.
    // A write posted before it is already in the writer's FIFO queue, ahead of this op.
    const draining = [...this.inflightReads];
    const previousHold = this.held;
    let release: () => void = () => undefined;
    this.held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const run = this.exclusiveChain.then(async () => {
      try {
        await Promise.all([previousHold, ...draining]);
        return await this.writer.request<T>(message);
      } finally {
        release();
      }
    });
    this.exclusiveChain = run.then(settle, settle);
    // #3578: the tail is recorded at submission, like writeRequest's. Recorded at dispatch it replaced
    // a write submitted after this op (held behind it), and a read posted during the op skipped it.
    this.trackWriteTail(message, run);
    return run;
  }
}
