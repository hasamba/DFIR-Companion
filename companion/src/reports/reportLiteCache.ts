// #2057: keep the filtered slim state of the case being viewed, keyed on an exact revision.
//
// Timeline gaps, the swimlane, the IOC blocklist, STIX and the interactive report each answer with a
// few KB computed in milliseconds, but each request used to rebuild the whole case from SQLite first
// (3-5 s on 70k events). The coalescer (stateLoadGate.ts) only shares loads that are in flight
// together; this cache keeps the last result for sequential requests.
//
// A report must never be built from a state older than any write to the case. So:
//
//   - The revision covers EVERY input of reports/filteredState.ts: the database (the pool's write
//     sequence, bumped when a write is SUBMITTED, plus the identity of the file itself), the
//     case.json (a deleted and re-created case), and each side file it reads (FILTERED_STATE_SIDE_FILES).
//   - A hit needs the revision taken at the request to equal the stored one.
//   - A miss loads through the coalescer, takes the revision again afterwards, and stores the result
//     only when nothing changed in between. A write that raced the load is never cached.
//   - No revision (no database yet, a stat that failed) means no caching: today's path.
//
// Only the STATE is kept. Each route still computes its answer per request, so wall-clock output
// (intel retirement, the blocklist's Generated stamp) and env thresholds stay live.
//
// Also the case-open panels' full-state cache (routes/caseOpenState.ts, #2126), with the same rules.
//
// Bounded: one case per writer, dropped after REPORT_LITE_IDLE_MS idle. The state is shared by every
// caller and must not be modified (tests/reports/filteredStateImmutable.test.ts).
//
// A caller may pass its request's abort signal (#1915): leaving stops only its own wait. A shared miss
// is dropped only when every caller has left it, and then only while still queued (stateLoadGate.ts).
// The whole lookup, revision stat included, is tracked work (analysis/pendingWork.ts): a request whose
// client left keeps its admission slot until the load it asked for has settled.

import { stat } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import { caseSqliteWorker } from "../analysis/caseSqliteWorker.js";
import { FILTERED_STATE_SIDE_FILES } from "./filteredState.js";
import { CaseLoadCoalescer, type CaseRead } from "./stateLoadGate.js";
import { JoinedSignal, abortError, untilAborted } from "../analysis/abortable.js";
import { trackedWork } from "../analysis/pendingWork.js";

/** How long the viewed case's state is kept without a request. A constant, not a setting. */
export const REPORT_LITE_IDLE_MS = 5 * 60 * 1000;

/** `ino:size:mtime:ctime` of a file, "absent" when it does not exist; throws on any other error. */
async function fileIdentity(path: string): Promise<string> {
  try {
    const s = await stat(path, { bigint: true });
    return `${s.ino}:${s.size}:${s.mtimeNs}:${s.ctimeNs}`;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return "absent";
    throw err;
  }
}

/**
 * The exact read revision of a case for the report-lite projection, or null when it cannot be
 * known (no database yet: a legacy JSON case still to migrate). Any write to an input changes it.
 */
export async function caseReadRevision(
  cases: CaseStore,
  dbPath: string,
  caseId: string,
): Promise<string | null> {
  const seq = caseSqliteWorker.writeSequence(dbPath);
  const db = await fileIdentity(dbPath);
  if (db === "absent") return null;
  const stateDir = cases.stateDir(caseId);
  // Not the -wal file: a read-only reader opening the database may create it, which no write did.
  const parts = await Promise.all([
    fileIdentity(cases.caseMetaPath(caseId)),
    ...FILTERED_STATE_SIDE_FILES.map((name) => fileIdentity(join(stateDir, name))),
  ]);
  // #3548: a write submitted while the stats ran may not have touched any file yet (WAL). The
  // revision is then not known: nothing is served from or stored in a cache under it.
  if (caseSqliteWorker.writeSequence(dbPath) !== seq) return null;
  return [dbPath, seq, db, ...parts].join("|");
}

/**
 * #3625: whether a kept revision is still the case's current one, judged synchronously by the database's
 * write sequence alone (caseReadRevision's first two parts). A hint for the heavy-read gate's warm
 * charge, never a reason to serve: a side-file or case.json change is not seen here, and the cache's own
 * lookup still decides hit or miss (a wrong hint only means the read waits for memory before it loads).
 */
export function revisionLikelyCurrent(revision: string | null, dbPath: string): boolean {
  if (revision === null) return false;
  return revision.startsWith(`${dbPath}|${caseSqliteWorker.writeSequence(dbPath)}|`);
}

/** The report-lite cache of one ReportWriter; `src` is read per request, so it may be a late binding. */
export function liteStateCache(
  src: () => { cases: CaseStore; state: { databasePath(caseId: string): string } },
): ReportLiteCache<InvestigationState> {
  return new ReportLiteCache<InvestigationState>((caseId) => {
    const { cases, state } = src();
    return caseReadRevision(cases, state.databasePath(caseId), caseId);
  });
}

interface Miss<T> {
  promise: Promise<T>;
  joiners: JoinedSignal;
}

interface Entry<T> {
  caseId: string;
  revision: string;
  value: T;
}

export class ReportLiteCache<T> {
  private entry: Entry<T> | null = null;
  private timer: NodeJS.Timeout | null = null;
  private readonly misses = new Map<string, Miss<T>>();

  constructor(
    private readonly revisionOf: (caseId: string) => Promise<string | null>,
    private readonly loads: CaseLoadCoalescer<T> = new CaseLoadCoalescer<T>(),
  ) {}

  /** Cases held (0 or 1). */
  get size(): number {
    return this.entry ? 1 : 0;
  }

  /** The revision kept for `caseId`, or null when another case or nothing is kept (#3625). */
  heldRevision(caseId: string): string | null {
    return this.entry?.caseId === caseId ? this.entry.revision : null;
  }

  load(caseId: string, read: CaseRead<T>, signal?: AbortSignal): Promise<T> {
    return trackedWork(() => this.lookup(caseId, read, signal));
  }

  private async lookup(caseId: string, read: CaseRead<T>, signal?: AbortSignal): Promise<T> {
    const revision = await this.safeRevision(caseId);
    if (signal?.aborted) throw abortError();
    if (revision === null) return this.loads.load(caseId, read, signal);
    const held = this.entry;
    if (held && held.caseId === caseId && held.revision === revision) {
      this.touch();
      return held.value;
    }
    // Misses at the same revision share one load: the revision taking a stat first must not split a
    // dashboard fan-out into several cohorts. Equal revisions mean no write landed between the two
    // arrivals, so the shared result is as fresh for the later caller as a load of its own.
    const key = `${caseId}\0${revision}`;
    const miss = this.misses.get(key) ?? this.startMiss(key, caseId, revision, read);
    miss.joiners.join(signal);
    return untilAborted(miss.promise, signal);
  }

  private startMiss(key: string, caseId: string, revision: string, read: CaseRead<T>): Miss<T> {
    const forget = (): void => {
      if (this.misses.get(key) === miss) this.misses.delete(key);
    };
    const joiners = new JoinedSignal(forget); // every caller left: a newcomer starts its own miss
    const miss: Miss<T> = { promise: this.miss(caseId, revision, read, joiners.signal), joiners };
    this.misses.set(key, miss);
    miss.promise.then(forget, forget);
    return miss;
  }

  private async miss(caseId: string, revision: string, read: CaseRead<T>, signal: AbortSignal): Promise<T> {
    const value = await this.loads.load(caseId, read, signal);
    // Stored only when nothing changed during the load: a write that raced it is never cached.
    if ((await this.safeRevision(caseId)) === revision) {
      this.entry = { caseId, revision, value };
      this.touch();
    }
    return value;
  }

  /** Drops the kept state if it is `caseId`'s (a deleted case, #2126). */
  forget(caseId: string): void {
    if (this.entry?.caseId === caseId) this.clear();
  }

  clear(): void {
    this.entry = null;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private async safeRevision(caseId: string): Promise<string | null> {
    try {
      return await this.revisionOf(caseId);
    } catch {
      return null; // unknown revision: never serve or store a cached state
    }
  }

  private touch(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => this.clear(), REPORT_LITE_IDLE_MS);
    this.timer.unref();
  }
}
