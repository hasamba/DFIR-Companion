/**
 * A memory budget for the heavy whole-case reads (#2846).
 *
 * THE PROBLEM. The heavy-read gate (composition/heavyReadGate.ts) runs HEAVY_READ_CONCURRENCY reads
 * at once. That bounds how MANY run, not how much memory they take, and on a large case each one
 * builds gigabytes. On a synthetic 72,000-event case one dashboard open peaked at 8.6 GB RSS and a
 * second open on top of it at 9.8 GB; a 16 GB machine with 6 GB used by other programs had the server
 * killed by the kernel at 8.4 GB.
 *
 * THE BUDGET. Before a heavy read starts, the gate asks this budget whether its estimated cost fits
 * next to the reads already running. A read that does not fit WAITS — the case opens more slowly.
 * When no heavy read is running and it still does not fit, it waits up to HEAVY_READ_IDLE_HOLD_MS for
 * memory to come back (idle worker isolates hand their heaps back within seconds), and then starts
 * anyway: a case too large for the machine still opens, one read at a time. That one read is the
 * remaining limit — nothing here makes a single read smaller, so a kill is still possible on a
 * machine that cannot hold one read. The count cap stays as a backstop.
 *
 * THE ESTIMATE is linear in the case's forensic event count, like the import memory guard's
 * (analysis/importMemoryGuard.ts), whose count source and reservations it reuses. Measured on a
 * synthetic 72,000-event case, one GET at a time on an idle server (RSS sampled every 200 ms): the
 * costliest read, the cockpit's cold load, added 2.95 GB (41 KB per event); asset-graph and
 * evidence-graph 2.6 GB; geo-map, lateral-paths, attack-mitigations, d3fend, adversary-hints and
 * ioc-risk about 1.9 GB each; most of the rest far less. HEAVY_READ_BYTES_PER_EVENT covers the
 * costliest measured read; cheap reads (a cache hit) are over-charged, which costs only time on a
 * machine short of memory. It is a calibration on synthetic data, not a proven upper bound: a real
 * case with many findings and IOCs costs more per event. The checks below are strict to make up for
 * it. A case whose events cannot be counted is charged as too large to share (it runs alone).
 *
 * WHAT A READ MUST FIT IN: the memory the OS can still give the process (free memory, capped by a
 * container limit), less what other admitted heavy reads and imports have reserved. That is the
 * limit whose crossing gets the server killed. A running read's own growth is counted both in free
 * memory and in its reservation, which makes the check stricter, never looser: on a machine with
 * room to spare reads still run side by side; on one without, they run one by one.
 * Not the V8 heap: the estimate is the whole process's growth (worker isolates and native memory
 * included), far more than a read adds to the main heap, and charging it there held every read of a
 * large case at the default heap limits (Docker, the desktop build) on machines with plenty of
 * memory. Imports do not see the reads' reservations (analysis/importMemoryGuard.ts reads free
 * memory, which a running read has already used): the sharing is one way.
 *
 * THE FLOOR (#3625). After the idle hold a read used to start anyway, whatever was free: on a large
 * case on a machine short of memory that start took the server past what the machine could give, and
 * the kernel killed it. Now it starts only if its FLOOR fits: what one read realistically adds when it
 * runs ALONE, HEAVY_READ_FLOOR_BYTES_PER_EVENT per event (measured, see the constant). The estimate
 * above still decides sharing and reservations; the floor only decides whether a lone read may start
 * after the hold. A read that cannot get even its floor waits until HEAVY_READ_MEMORY_GIVE_UP_MS, and
 * then the gate answers every waiting read "busy" (composition/heavyReadGate.ts): the dashboard
 * retries and then says some panels could not load. A slow or partial dashboard instead of a killed
 * server, which loses every open view and any import in progress.
 *
 * THE WARM CHARGE (#3625). Most case-open panel reads build on one kept copy of the case
 * (composition/heavyReadWarmRoutes.ts). While that copy is kept at the case's current revision such a
 * read only builds its answer on top, so it is charged HEAVY_READ_WARM_BYTES_PER_EVENT instead: with
 * nothing running it starts alone at once when that fits, instead of each one waiting the idle hold.
 * The read's exact revision is taken when it arrives; it is charged warm only when the copy is kept at
 * exactly that revision and the database has not been written since. A write that lands after that
 * check would make it build a whole case, so the gate makes every whole-case build in a warm read wait
 * for the floor first (analysis/wholeCaseLoadLimit.ts beforeWholeCaseBuild).
 *
 * The event count is read through the forensic index and kept per case for HEAVY_READ_COUNT_TTL_MS,
 * so a burst of 33 reads asks for it once.
 */
import { HEAVY_READ_WARM_ROUTES, type KeptCaseCopy } from "./heavyReadWarmRoutes.js";

/** Estimated memory one heavy read builds, per forensic event in the case (see the header). */
export const HEAVY_READ_BYTES_PER_EVENT = 42 * 1024;
/**
 * What one read needs when it runs alone, per forensic event (#3625). Measured on a synthetic case of
 * 210,000 forensic events (and 100,000 super-timeline rows), one cold GET per fresh server, cgroup
 * memory.peak less the idle baseline: host-ranking 3.18 GB and evidence-graph 3.16 GB (about 15.5 KB
 * per event, the costliest panel reads), cockpit, ioc-risk, hypotheses, geo-map, asset-graph and
 * timeline.jsonl 2.7-2.8 GB, swimlane 1.8 GB, state 0.3 GB. The floor is the costliest panel read,
 * rounded up. Not the on-demand Word report (5.1 GB in that run, which then failed with a 500): a
 * floor sized on it refused, under a 6 GB cap, five of six case-open reads master answered.
 */
export const HEAVY_READ_FLOOR_BYTES_PER_EVENT = 16 * 1024;
/**
 * What a read charged as WARM may build, per forensic event (#3625): its kept case copy is held, so only
 * its answer is new. Measured on the 210,000-event synthetic case, one read at a time over a held copy
 * (cgroup peak above the usage just before): host-ranking 106 MB (0.5 KB per event, the costliest listed
 * read), the rest under 75 MB. About eight times that, for real cases with more findings and IOCs: a
 * calibration on synthetic data, like the two figures above, not a proven bound.
 */
export const HEAVY_READ_WARM_BYTES_PER_EVENT = 4 * 1024;
/** How long a case's event count is reused before it is read again. */
export const HEAVY_READ_COUNT_TTL_MS = 30_000;
/** While a read waits only for memory, how often the gate looks again (memory frees as GC runs). */
export const HEAVY_READ_BUDGET_RECHECK_MS = 1_000;
/** With no heavy read running, the longest a read waits for memory before it starts anyway. */
export const HEAVY_READ_IDLE_HOLD_MS = 30_000;
/** With nothing running, the longest reads wait for their floor before they are all answered busy. */
export const HEAVY_READ_MEMORY_GIVE_UP_MS = 90_000;

/** What the process can allocate now. */
export interface HeavyReadMemorySnapshot {
  /** Free memory the OS can still give the process, capped by any container limit. */
  availableBytes: number;
}

export interface HeavyReadBudget {
  /** Estimated bytes a heavy read of this case needs; 0 when it cannot be estimated. */
  estimate(caseId: string): Promise<number>;
  /** Whether a read needing `needBytes` fits next to `reservedBytes` already admitted. */
  fits(needBytes: number, reservedBytes: number): boolean;
  /** What a read estimated at `needBytes` realistically needs when it runs alone (#3625). */
  floor(needBytes: number): number;
  /**
   * The case's exact read revision (reports/reportLiteCache.ts caseReadRevision), or null when it
   * cannot be known: taken when a read arrives, for warmCost (#3625).
   */
  revision(caseId: string): Promise<string | null>;
  /**
   * The warm charge of a read of `caseId` at `path` (#3625), or undefined when it has none: the path
   * is not listed, the case was never counted, or the copy it builds on is not kept at exactly
   * `revision` (taken when the read arrived) with no database write since. Synchronous: the gate asks
   * when the read can start, not when it arrives.
   */
  warmCost(caseId: string, path: string, revision: string | null | undefined): number | undefined;
  /** The numbers the decision used, for the session log: no case content. */
  describe(): string;
}

export interface HeavyReadBudgetDeps {
  countEvents(caseId: string): Promise<number>;
  probe?: () => HeavyReadMemorySnapshot;
  /** The case's exact read revision (#3625), or null when it cannot be known. */
  readRevision?: (caseId: string) => Promise<string | null>;
  /**
   * The revision of the copy a warm read builds on, kept for `caseId`, or null when none is kept or the
   * database was written since (#3625).
   */
  keptRevision?: (caseId: string, copy: KeptCaseCopy) => string | null;
  /** Memory admitted imports have reserved (analysis/importMemoryGuard.ts). */
  importReservedBytes?: () => number;
  now?: () => number;
}

export function processHeavyReadSnapshot(): HeavyReadMemorySnapshot {
  return { availableBytes: process.availableMemory() };
}

export function createHeavyReadBudget(deps: HeavyReadBudgetDeps): HeavyReadBudget {
  const probe = deps.probe ?? processHeavyReadSnapshot;
  const now = deps.now ?? Date.now;
  const counts = new Map<string, { events: number; at: number }>();
  const pending = new Map<string, Promise<number>>();

  const countOf = (caseId: string): Promise<number> => {
    const held = counts.get(caseId);
    if (held && now() - held.at < HEAVY_READ_COUNT_TTL_MS) return Promise.resolve(held.events);
    const inFlight = pending.get(caseId);
    if (inFlight) return inFlight;
    const read = deps
      .countEvents(caseId)
      .then((events) => {
        const n = Number.isFinite(events) && events >= 0 ? events : Number.POSITIVE_INFINITY;
        if (Number.isFinite(n)) counts.set(caseId, { events: n, at: now() });
        return n;
      })
      .catch(() => Number.POSITIVE_INFINITY) // unknown size: run it alone, never next to another read
      .finally(() => pending.delete(caseId));
    pending.set(caseId, read);
    return read;
  };

  return {
    async estimate(caseId) {
      return (await countOf(caseId)) * HEAVY_READ_BYTES_PER_EVENT;
    },
    fits(needBytes, reservedBytes) {
      if (needBytes <= 0) return true;
      const imports = deps.importReservedBytes?.() ?? 0;
      return needBytes <= probe().availableBytes - imports - reservedBytes;
    },
    floor(needBytes) {
      if (!(needBytes > 0)) return needBytes;
      return (needBytes / HEAVY_READ_BYTES_PER_EVENT) * HEAVY_READ_FLOOR_BYTES_PER_EVENT;
    },
    async revision(caseId) {
      try {
        return deps.readRevision ? await deps.readRevision(caseId) : null;
      } catch {
        return null; // unknown: no warm charge
      }
    },
    warmCost(caseId, path, revision) {
      const copy = HEAVY_READ_WARM_ROUTES.get(path);
      // The last count read, even past its reuse time: a read queued behind a slow cold one asks here
      // after the TTL. It only scales this small charge (the floor the guard waits for was taken on
      // arrival, as before).
      const held = counts.get(caseId);
      if (!copy || !deps.keptRevision || !held || !revision) return undefined;
      // Exactly the revision the read arrived at: a case.json or side-file edit moves it too.
      if (deps.keptRevision(caseId, copy) !== revision) return undefined;
      return held.events * HEAVY_READ_WARM_BYTES_PER_EVENT;
    },
    describe() {
      const imports = deps.importReservedBytes?.() ?? 0;
      return `available ${gb(probe().availableBytes)}, imports reserved ${gb(imports)}`;
    },
  };
}

/** Bytes as "N.N GB" for the session log. */
export function gb(bytes: number): string {
  return Number.isFinite(bytes) ? `${(bytes / 1024 ** 3).toFixed(1)} GB` : "unknown";
}
