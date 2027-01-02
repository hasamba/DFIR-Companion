/**
 * Admission control for the heavy whole-case reads (#1915, reopened).
 *
 * THE PROBLEM. Each of these GETs reads the whole case and then builds and serialises its answer on
 * the main thread. analysis/wholeCaseLoadLimit.ts bounds the LOADS, but not that per-request work,
 * and nothing stopped work for a client that had given up. A burst of clients with a 30 s timeout
 * built a backlog that kept the event loop busy for minutes after they stopped: /health went dark.
 *
 * THE GATE. At most HEAVY_READ_CONCURRENCY of these requests run at once, process-wide. Up to
 * HEAVY_READ_QUEUE_LIMIT more wait in arrival order. Past that the answer is an immediate 503 with
 * Retry-After and the SERVER_BUSY_HEADER marker, which the dashboard retries on its own. A queued
 * request whose client disconnects leaves the queue and its handler never runs. A running one gives
 * its slot back when its answer is sent, or — once its client has gone — when the uncancellable work
 * it started has settled (analysis/pendingWork.ts: a whole-case load cannot be stopped mid-read, and
 * one caller leaving never cancels a load another caller shares). Freeing the slot at socket close
 * instead let every disconnect start a new handler while the abandoned loads piled up behind the load
 * limiter, out of the gate's sight. A shared load is counted once, on the request that started it: a
 * request that only joined it frees its slot when its own wait ends (#2126, routes/caseOpenState.ts).
 * A handler with nothing pending frees its slot at once; a slot is never held past
 * HEAVY_READ_ABANDONED_MAX_HOLD_MS, so a hung load cannot leak it. The handlers stop early on their
 * own (http/requestAbort.ts).
 *
 * NORMAL USE NEVER SEES A 503. One case open fires 38 of these reads (#2119, #2121, #2127, #3195,
 * #3235, #3267, #3509, #3527; #3503 took the chain out, #3546 host-duplicates); the caps hold two such
 * fan-outs together (tests/composition/heavyReadGate.test.ts pins it, with 4 places to spare: three
 * more case-open gated paths mean HEAVY_READ_QUEUE_LIMIT has to move).
 * The numbers are constants, not settings, for the same reason as READ_WORKER_COUNT: they size the
 * server, not the analyst's workflow.
 *
 * MOUNTED PER-EXACT-PATH like composition/aiRateLimit.ts (plus HEAVY_READ_PATTERNS for a path that
 * carries an id, #3195), and only over GET/HEAD: every write, and
 * every light read, passes straight through. /health is never covered. Left out on purpose:
 * report/:file (a pre-generated file read from disk, no case load), and the super-timeline (a paged
 * worker-pool query with its own count ceiling, #2069; if gated, an analyst's search would queue behind
 * the case-open fan-out). /login-graph IS gated although it reads only the super-timeline: it is a
 * case-open panel load that streams every super-timeline row, not an analyst's interactive search
 * (#2121). /ioc-provenance(-chain) are gated by path only: their scan is shared per case (#1447), and
 * one caller leaving must never cancel it. Panels on the overview load (no forensic rows) are left out
 * too: /compliance, /handoff, /intel-retirement (#2127), and /second-opinion (#3267). So is
 * /ioc-exclude: it reads the overview load for one small array, and gating it would make the exclude
 * menu wait behind a case-open fan-out.
 * GET /custody/verify is not gated either: a re-hash of a large disk image can run for minutes and
 * would hold a slot the case-open reads need, so its route runs one verify per case at a time and
 * every concurrent caller shares that run's answer (#3195).
 *
 * A MEMORY BUDGET (#2846). The count cap bounds how many reads run, not how much memory they take;
 * on a large case four of them took a server past what the machine could give. With a budget
 * (composition/heavyReadMemoryBudget.ts) a read also waits, in arrival order, until its estimated
 * memory fits next to the reads already running. When none is running and the read still does not
 * fit, it waits up to HEAVY_READ_IDLE_HOLD_MS for memory to come back, then starts ALONE if its floor
 * (what one read realistically needs by itself) fits, so a large case on a small machine opens slowly
 * instead of never (#3625). If even the floor does not fit by HEAVY_READ_MEMORY_GIVE_UP_MS, every
 * waiting read is answered busy, and so is each new one while the floor still does not fit, until a
 * read starts again: forcing the read in is what took a server past the machine's memory and got it
 * killed. A read held back only by the budget is
 * looked at again every HEAVY_READ_BUDGET_RECHECK_MS, as well as whenever a read finishes. The
 * session log gets one line when reads start waiting for memory and one when the queue has drained.
 *
 * IDENTICAL READS SHARE ONE ANSWER (#2846). With a coalescer (composition/heavyReadCoalescer.ts) a
 * case-open panel read identical to one still waiting in the queue joins it instead of taking a queue
 * place, and gets a copy of its answer, so a second dashboard on the same case does not queue a
 * second round of the same work.
 */
import type { Express, NextFunction, Request, Response } from "express";
import { requestAbortSignal } from "../http/requestAbort.js";
import {
  SERVER_BUSY_ERROR,
  SERVER_BUSY_HEADER,
  SERVER_BUSY_RETRY_AFTER_SECONDS,
  answerServerBusy,
} from "../http/serverBusy.js";
import { WorkTracker } from "../analysis/pendingWork.js";
import { runWithWholeCaseBuildGuard } from "../analysis/wholeCaseLoadLimit.js";
import {
  HEAVY_READ_BUDGET_RECHECK_MS,
  HEAVY_READ_IDLE_HOLD_MS,
  HEAVY_READ_MEMORY_GIVE_UP_MS,
  gb,
  type HeavyReadBudget,
} from "./heavyReadMemoryBudget.js";
import { logLine } from "../logging/serverLogger.js";
import { HeavyReadCoalescer, relPathOf } from "./heavyReadCoalescer.js";
import { HEAVY_READ_WARM_ROUTES } from "./heavyReadWarmRoutes.js";

/** Heavy reads running at once, across every case. Two read workers, plus room for cheap cache hits. */
export const HEAVY_READ_CONCURRENCY = 4;
/** Heavy reads waiting for a slot before the next one is refused with 503. */
export const HEAVY_READ_QUEUE_LIMIT = 76;
/** What a refused client is told to wait, in seconds. */
export const HEAVY_READ_RETRY_AFTER_SECONDS = SERVER_BUSY_RETRY_AFTER_SECONDS;
/** Safety net: the longest a disconnected request's slot waits for its abandoned work to settle. */
export const HEAVY_READ_ABANDONED_MAX_HOLD_MS = 120_000;
/** While reads wait for memory, the shortest time between two retakes of their case's revision (#3625). */
export const HEAVY_READ_REVISION_RETAKE_MS = 250;
export { SERVER_BUSY_ERROR, SERVER_BUSY_HEADER }; // #3660: defined in http/serverBusy.ts
/** A warm read that had to load the case and never found the memory for it (#3625). */
export const HEAVY_READ_NO_MEMORY_ERROR =
  "not enough free memory on this machine to load this case right now — close other programs and reload";
/**
 * Set to "1" on a light (ungated) case read's answer while case reads wait for memory (#3626), so
 * the dashboard's "loading in background" chip can say why its panels are slow without a gated read.
 */
export const READ_MEMORY_WAIT_HEADER = "X-DFIR-Read-Memory-Wait";

/** The covered GETs, relative to /cases/:id: each loads the whole case. */
export const HEAVY_READ_PATHS: ReadonlySet<string> = new Set([
  "/state",
  "/swimlane",
  "/ioc-sources",
  "/timeline-gaps",
  "/export/ioc-blocklist",
  "/export/stix",
  "/report/interactive",
  // #2119: the remaining ReportWriter reads, the panel loaders and the on-demand exports.
  "/asset-graph",
  "/evidence-graph",
  "/lateral-paths",
  "/phases",
  "/beacon-candidates",
  "/anomalies",
  "/host-ranking",
  "/d3fend-countermeasures",
  "/attack-mitigations",
  "/geo-map",
  "/geo-map.csv",
  "/attack-layer.json",
  "/adversary-hints",
  "/mobile-summary",
  "/presentation",
  "/present/export",
  "/incident-timeline.csv",
  "/timeline.jsonl",
  "/report.docx",
  "/timesketch-omitted",
  "/ioc-provenance",
  "/ioc-provenance-chain",
  // #2121: the case-open panel loaders with their own whole-case load (or super-timeline scan).
  "/ioc-risk",
  "/customer-exposure",
  "/cockpit",
  "/sessions",
  "/campaign-scope",
  "/served-exposure",
  "/kerberoast-chain",
  "/tls-graph",
  "/sensitive-access",
  "/data-leaving", // #3235: a super-timeline scan
  "/playbook-match",
  "/hypotheses",
  "/host-scope",
  // Not /host-duplicates (#3546): its network-identity half reads only the forensic logon rows now, and
  // its blocking half the same memoized host scan /host-duplicates/blocking runs ungated (#3531).
  "/second-look/preview",
  "/known-unknowns",
  "/login-graph",
  // #2206: the Sigma re-grade preview re-parses the stored import files and scans the super-timeline.
  "/sigma/regrade",
  // #3195: the remaining whole-case loads. /trusted-activity and /attribution-gap-leads are case-open
  // panel reads; the two cross-upload matchers scan the super-timeline; the rest are on demand.
  "/stats",
  "/trusted-activity",
  "/proxy-host-identity-matches",
  "/resolver-endpoint-matches",
  "/dns-connection-cross-upload-matches",
  "/endpoint-dns-connection-cross-upload-matches",
  "/mobile-permission-chains",
  "/attribution-gap-leads",
  "/anon-entities",
  // #3267: whole-case loads through a route-local helper. /main-source and /remediation are case-open
  // panel reads; the two coach reads are API-only.
  "/main-source",
  "/coach/next-actions",
  "/coach/next-action",
  "/remediation",
  // #3509: the Playbook GET reads the shared case-open state for its hunt-language plan and can be
  // the request that starts that whole-case load, so it is admitted like the panels it shares with.
  "/playbook",
  // #3527: GET collect-requests reads the same shared case-open state (#3506) on every dashboard render,
  // and the first reader of a revision starts that whole-case load.
  "/collect-requests",
  // Three on-demand reads that loaded the whole case outside the gate. Not shared: each redacted
  // export is its own package with its own custody entry.
  "/deep-pass/preview",
  "/export/redacted",
  "/static-report-attestations",
]);

/**
 * Gated GETs that never start on the floor (#3625): the on-demand Word report measured 5.1 GB on a
 * 210,000-event synthetic case, far past the panel floor, so it waits for its full estimate.
 */
export const HEAVY_READ_FULL_ESTIMATE_PATHS: ReadonlySet<string> = new Set(["/report.docx"]);

/** Covered GETs whose path carries an id, matched on the lowercased relative path (#3195). */
export const HEAVY_READ_PATTERNS: readonly RegExp[] = [/^\/hunt-requirements\/[^/]+\/checklist$/];

/** True when a GET to this path (relative to /cases/:id, as relPathOf gives it) is gated. */
export function isHeavyReadPath(path: string): boolean {
  return HEAVY_READ_PATHS.has(path) || HEAVY_READ_PATTERNS.some((pattern) => pattern.test(path));
}

export interface HeavyReadLimits {
  concurrency: number;
  queueLimit: number;
  retryAfterSeconds: number;
  /** Defaults to HEAVY_READ_ABANDONED_MAX_HOLD_MS. */
  abandonedMaxHoldMs?: number;
  /** With a budget: defaults to HEAVY_READ_IDLE_HOLD_MS. */
  idleHoldMs?: number;
  /** With a budget: defaults to HEAVY_READ_MEMORY_GIVE_UP_MS (#3625). */
  memoryGiveUpMs?: number;
}

const DEFAULT_LIMITS: HeavyReadLimits = {
  concurrency: HEAVY_READ_CONCURRENCY,
  queueLimit: HEAVY_READ_QUEUE_LIMIT,
  retryAfterSeconds: HEAVY_READ_RETRY_AFTER_SECONDS,
  abandonedMaxHoldMs: HEAVY_READ_ABANDONED_MAX_HOLD_MS,
};

/** Whether a read may start now, and if so beside others, alone, or alone on its warm charge (#3625). */
type Admission = false | "shared" | "alone" | "warm";

/** What the gate knows of a read when it decides whether it may start. */
interface ReadAsk {
  /** Estimated bytes it needs (0 without a budget). */
  need: number;
  /** What it needs alone, after the idle hold (#3625). */
  floor: number;
  caseId?: string;
  path?: string;
  /** The case's exact read revision when it arrived (#3625), or null when not known. */
  revision?: string | null;
}

interface Waiter extends ReadAsk {
  start: (mode: Exclude<Admission, false>) => void;
  refuse: () => void;
  signal: AbortSignal;
}

export class HeavyReadGate {
  private running = 0;
  private reserved = 0;
  /** When the queue's head started waiting for memory (0 when it is not). */
  private heldSince = 0;
  /** When a read was first refused with nothing running (0 when none is); cleared when any starts. */
  private idleRefusedAt = 0;
  /** Running reads of unknown size, or started on their floor: nothing runs beside them. */
  private alone = 0;
  /** The gate gave up waiting for memory (#3625); cleared when any read starts. */
  private gaveUp = false;
  private recheck: NodeJS.Timeout | null = null;
  /** A revision retake is in flight, and when the last one started (retakeRevisions). */
  private retaking = false;
  private retakenAt = 0;
  /** Cases whose warm guess a read just disproved (#3625): no warm charge until a read starts normally. */
  private readonly warmMissed = new Set<string>();
  private readonly queue: Waiter[] = [];
  private readonly limits: Required<HeavyReadLimits>;

  constructor(
    limits: HeavyReadLimits = DEFAULT_LIMITS,
    private readonly budget?: HeavyReadBudget,
  ) {
    const { concurrency, queueLimit, retryAfterSeconds } = limits;
    const abandonedMaxHoldMs = limits.abandonedMaxHoldMs ?? HEAVY_READ_ABANDONED_MAX_HOLD_MS;
    const idleHoldMs = limits.idleHoldMs ?? HEAVY_READ_IDLE_HOLD_MS;
    const memoryGiveUpMs = limits.memoryGiveUpMs ?? HEAVY_READ_MEMORY_GIVE_UP_MS;
    if (!Number.isInteger(concurrency) || concurrency < 1)
      throw new Error(`heavy read concurrency must be a positive integer, got ${concurrency}`);
    if (!Number.isInteger(queueLimit) || queueLimit < 0)
      throw new Error(`heavy read queue limit must be a non-negative integer, got ${queueLimit}`);
    if (!(retryAfterSeconds > 0)) throw new Error(`retry-after must be positive, got ${retryAfterSeconds}`);
    if (!(abandonedMaxHoldMs > 0))
      throw new Error(`abandoned max hold must be positive, got ${abandonedMaxHoldMs}`);
    if (!(idleHoldMs >= 0)) throw new Error(`idle hold must be non-negative, got ${idleHoldMs}`);
    if (!(memoryGiveUpMs >= idleHoldMs))
      throw new Error(`memory give-up must be at least the idle hold, got ${memoryGiveUpMs}`);
    this.limits = {
      concurrency,
      queueLimit,
      retryAfterSeconds,
      abandonedMaxHoldMs,
      idleHoldMs,
      memoryGiveUpMs,
    };
  }

  /** Requests running now. */
  get active(): number {
    return this.running;
  }

  /** Requests waiting for a slot. */
  get waiting(): number {
    return this.queue.length;
  }

  /**
   * True while case reads are held back by memory rather than by the count cap (#3626): drain()
   * marked the head held for memory with a slot free and a read still waits, or the gate gave up
   * waiting and answers busy until a read starts again.
   */
  get memoryWait(): boolean {
    if (this.gaveUp) return true;
    return this.heldSince > 0 && this.queue.length > 0 && this.running < this.limits.concurrency;
  }

  /** Estimated bytes the running reads hold. */
  get reservedBytes(): number {
    return this.reserved;
  }

  /** Admit a heavy read of `caseId` at `path`; with a budget its memory estimate is read first. */
  admit(res: Response, next: NextFunction, caseId?: string, path?: string): void {
    const budget = this.budget;
    if (!budget || !caseId) return this.enter(res, next, { need: 0, floor: 0 });
    const fullOnly = path !== undefined && HEAVY_READ_FULL_ESTIMATE_PATHS.has(path);
    // The exact revision is taken now, with the estimate: a warm charge needs the copy kept at it (#3625).
    Promise.all([budget.estimate(caseId), budget.revision(caseId)]).then(
      ([need, revision]) =>
        this.enter(res, next, { need, floor: fullOnly ? need : budget.floor(need), caseId, path, revision }),
      () => this.enter(res, next, { need: Number.POSITIVE_INFINITY, floor: Number.POSITIVE_INFINITY }), // unknown: alone
    );
  }

  /**
   * The warm charge of `ask` when it fits now with nothing running (#3625), else undefined: its kept
   * case copy is held, so it starts alone at once instead of waiting the idle hold.
   */
  private warmFit(ask: ReadAsk): number | undefined {
    if (!this.budget || this.running > 0 || !ask.caseId || !ask.path) return undefined;
    if (this.warmMissed.has(ask.caseId)) return undefined;
    if (!Number.isFinite(ask.need) || !Number.isFinite(ask.floor)) return undefined;
    const warm = this.budget.warmCost(ask.caseId, ask.path, ask.revision);
    return warm !== undefined && this.budget.fits(warm, 0) ? warm : undefined;
  }

  /** Whether a read may start now, and how. */
  private admission(ask: ReadAsk): Admission {
    const { need, floor } = ask;
    if (!this.budget) return this.running < this.limits.concurrency ? "shared" : false;
    if (this.running === 0) {
      // An unknown size (the count failed) has no estimate to wait for: it starts, and runs alone.
      if (!Number.isFinite(need)) return "alone";
      if (this.budget.fits(need, 0)) return "shared";
      // Its kept case copy is held (#3625): only its answer is new, so no hold for it.
      if (this.warmFit(ask) !== undefined) return "warm";
      // Nothing running and still no room: the memory is held by garbage the runtime has not handed
      // back yet, by an import, or by other programs. Wait for it, at most HEAVY_READ_IDLE_HOLD_MS:
      // then one read starts ALONE if its floor fits (#3625), so a case too large for the estimate
      // opens slowly, never not at all, and never on memory the machine does not have. The hold is the
      // gate's, not the read's: it starts when a read is first refused with nothing running, so a
      // read that waited behind others still waits the full hold for memory.
      if (this.idleRefusedAt === 0) this.idleRefusedAt = Date.now();
      if (this.idleFor() < this.limits.idleHoldMs) return false;
      return this.budget.fits(floor, 0) ? "alone" : false;
    }
    if (this.alone > 0 || !Number.isFinite(need)) return false;
    return this.running < this.limits.concurrency && this.budget.fits(need, this.reserved) ? "shared" : false;
  }

  /** How long reads have waited for memory with nothing running (0 when they have not). */
  private idleFor(): number {
    return this.idleRefusedAt > 0 ? Date.now() - this.idleRefusedAt : 0;
  }

  /** After the gate gave up, a new read that cannot get its floor now is answered busy at once. */
  private stillShort(need: number, floor: number): boolean {
    if (!this.gaveUp || !this.budget || this.running > 0 || !Number.isFinite(need)) return false;
    return !this.budget.fits(floor, 0);
  }

  /** The memory numbers behind a decision, for the session log (#3625): no case content. */
  private numbers(need: number, floor: number): string {
    const m = process.memoryUsage();
    const mb = (n: number): number => Math.round(n / 1024 ** 2);
    const budget = this.budget ? `, ${this.budget.describe()}` : "";
    return `rss ${mb(m.rss)} MB, heap ${mb(m.heapUsed)} MB${budget}; read estimate ${gb(need)}, floor ${gb(floor)}`;
  }

  /**
   * The session log for memory waits (#2846): one line when a read first waits for memory, one when
   * the queue has drained, and one whenever a read starts without room after the idle hold. Not one
   * per read.
   */
  private noteHeld(held: boolean, head?: Waiter): void {
    if (held === this.heldSince > 0) return;
    if (held) {
      this.heldSince = Date.now();
      const each =
        head && Number.isFinite(head.need) ? ` (about ${(head.need / 1024 ** 3).toFixed(1)} GB each)` : "";
      logLine(
        `[heavy-read] short of memory: case reads wait for memory${each}; ${this.running} running, ${this.queue.length} queued`,
      );
      return;
    }
    const waited = Math.round((Date.now() - this.heldSince) / 1000);
    this.heldSince = 0;
    logLine(`[heavy-read] memory wait over after ${waited}s`);
  }

  private enter(res: Response, next: NextFunction, ask: ReadAsk): void {
    const signal = requestAbortSignal(res);
    if (signal.aborted) return; // the client is already gone: nothing to answer
    if (this.queue.length === 0) {
      const admitted = this.admission(ask);
      if (admitted) return this.start(res, next, ask, admitted);
      if (this.stillShort(ask.need, ask.floor)) return this.refuse(res);
    } else if (this.warmFit(ask) !== undefined) {
      // Reads wait for memory with nothing running: a warm read goes ahead of them (startWarmBehind).
      return this.start(res, next, ask, "warm");
    }
    if (this.queue.length >= this.limits.queueLimit) return this.refuse(res);
    const waiter: Waiter = {
      ...ask,
      start: (mode) => this.start(res, next, waiter, mode), // its revision may have been retaken
      refuse: () => this.refuse(res),
      signal,
    };
    this.queue.push(waiter);
    this.scheduleRecheck();
    signal.addEventListener(
      "abort",
      () => {
        const at = this.queue.indexOf(waiter);
        if (at >= 0) this.queue.splice(at, 1); // its handler never runs
      },
      { once: true },
    );
  }

  private start(res: Response, next: NextFunction, ask: ReadAsk, mode: Exclude<Admission, false>): void {
    const { need, floor } = ask;
    const warm = mode === "warm";
    const alone = mode !== "shared";
    const held = warm ? (this.warmFit(ask) ?? 0) : Number.isFinite(need) ? need : 0;
    if (mode === "alone" && Number.isFinite(need) && this.idleRefusedAt > 0) {
      const waited = Math.round(this.idleFor() / 1000);
      logLine(
        `[heavy-read] starting a case read alone after waiting ${waited}s for memory (${this.numbers(need, floor)})`,
      );
    }
    // A warm read neither ends a memory wait nor the give-up (#3625): it builds little, and the read
    // that waits for memory still starts when its own hold is over.
    if (!warm) {
      this.idleRefusedAt = 0;
      this.gaveUp = false;
      if (ask.caseId) this.warmMissed.delete(ask.caseId);
    }
    this.running++;
    this.reserved += held;
    if (alone) this.alone++;
    const work = new WorkTracker();
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      this.running--;
      this.reserved -= held;
      if (alone) this.alone--;
      this.drain();
    };
    res.once("finish", release);
    res.once("close", () => {
      if (res.writableEnded) return release(); // answered: nothing left running for it
      // The client left mid-request: hold the slot until the work it started has settled.
      const safetyNet = setTimeout(release, this.limits.abandonedMaxHoldMs);
      safetyNet.unref();
      work.whenIdle(() => {
        clearTimeout(safetyNet);
        release();
      });
    });
    // Every start sets the build guard, none included: a read can start from another's `finish`, in
    // that read's context, and must not inherit its guard. A warm read's guess that its case copy is
    // held can be wrong: every whole-case build it starts waits first.
    const guard = warm ? this.buildGuard(ask, () => !released) : undefined;
    work.run(() => runWithWholeCaseBuildGuard(guard, next));
  }

  /**
   * The guard around a warm read (#3625, analysis/wholeCaseLoadLimit.ts): its first whole-case build
   * waits until the read's floor fits — what a read started after the idle hold must fit too — looking
   * again every HEAVY_READ_BUDGET_RECHECK_MS. Past HEAVY_READ_MEMORY_GIVE_UP_MS, or once the read's slot
   * has been released (its client left and the safety net ran out), it fails the build: the handler
   * answers its error. Once a build has been let through the read is a floor-admitted read, and later
   * builds pass. It takes no client signal: other callers may share the build it guards. A build means
   * the guess was wrong, so the case gets no warm charge until a read of it starts the ordinary way or
   * a guarded build is let through (warmMissed).
   */
  private buildGuard(ask: ReadAsk, live: () => boolean): () => Promise<void> {
    let passed: Promise<void> | undefined;
    return () => {
      if (!passed && ask.caseId) this.warmMissed.add(ask.caseId);
      passed ??= this.untilFloorFits(ask, live);
      return passed;
    };
  }

  private untilFloorFits(ask: ReadAsk, live: () => boolean): Promise<void> {
    const budget = this.budget;
    const fits = (): boolean => !budget || budget.fits(ask.floor, 0);
    const pass = (): void => {
      if (ask.caseId) this.warmMissed.delete(ask.caseId);
    };
    if (fits()) return Promise.resolve(pass());
    logLine(
      `[heavy-read] a case read expected a kept copy and must load the case: waiting for memory (${this.numbers(ask.need, ask.floor)})`,
    );
    const since = Date.now();
    return new Promise((resolve, reject) => {
      const look = (): void => {
        if (!live()) return reject(new Error(HEAVY_READ_NO_MEMORY_ERROR));
        if (fits()) return resolve(pass());
        if (Date.now() - since >= this.limits.memoryGiveUpMs) {
          logLine(
            `[heavy-read] not enough free memory to load the case for a read (${this.numbers(ask.need, ask.floor)})`,
          );
          return reject(new Error(HEAVY_READ_NO_MEMORY_ERROR));
        }
        setTimeout(look, HEAVY_READ_BUDGET_RECHECK_MS).unref();
      };
      setTimeout(look, HEAVY_READ_BUDGET_RECHECK_MS).unref();
    });
  }

  /** Start waiters in arrival order while the head fits; a head that does not fit holds the rest. */
  private drain(): void {
    for (;;) {
      const head = this.queue[0];
      if (!head) break;
      if (head.signal.aborted) {
        this.queue.shift();
        continue;
      }
      const admitted = this.admission(head);
      if (!admitted) {
        if (this.running === 0 && this.idleFor() >= this.limits.memoryGiveUpMs) return this.giveUp(head);
        if (this.startWarmBehind()) continue;
        this.retakeRevisions();
        if (this.budget && this.running < this.limits.concurrency) this.noteHeld(true, head);
        return this.scheduleRecheck();
      }
      this.queue.shift();
      head.start(admitted);
    }
    if (this.heldSince > 0) this.noteHeld(false); // the queue is empty
  }

  /**
   * While the head waits for memory with nothing running, the first read behind it whose warm charge
   * fits starts alone (#3625): it builds little and is over in seconds, and the head's hold clock keeps
   * running, so the head still starts as soon as its hold is over and its floor fits.
   */
  private startWarmBehind(): boolean {
    if (this.running > 0) return false;
    const at = this.queue.findIndex((w, i) => i > 0 && !w.signal.aborted && this.warmFit(w) !== undefined);
    if (at < 0) return false;
    const [waiter] = this.queue.splice(at, 1);
    waiter.start("warm");
    return true;
  }

  /**
   * While reads wait for memory with nothing running, the revision of each case a warm-listed read waits
   * on is taken again (#3625), at most every HEAVY_READ_REVISION_RETAKE_MS, then the queue is looked at
   * again. The revision a read took on arrival can be older than the copy a read ahead of it then built
   * (the database file's identity can move with no write in between), and a warm charge needs an exact
   * match. Only the revision is updated on the waiting read, in place: the queue keeps its identity.
   */
  private retakeRevisions(): void {
    const budget = this.budget;
    if (!budget || this.running > 0 || this.retaking) return;
    if (Date.now() - this.retakenAt < HEAVY_READ_REVISION_RETAKE_MS) return;
    const cases = new Set<string>();
    for (const w of this.queue)
      if (w.caseId && w.path && HEAVY_READ_WARM_ROUTES.has(w.path)) cases.add(w.caseId);
    if (!cases.size) return;
    this.retaking = true;
    this.retakenAt = Date.now();
    const taken = [...cases].map(async (caseId) => [caseId, await budget.revision(caseId)] as const);
    void Promise.all(taken).then((revisions) => {
      const latest = new Map(revisions);
      for (const w of this.queue) if (w.caseId && latest.has(w.caseId)) w.revision = latest.get(w.caseId);
      this.retaking = false;
      this.drain();
    });
  }

  /**
   * Nothing running, and the head's floor still does not fit after HEAVY_READ_MEMORY_GIVE_UP_MS
   * (#3625): every waiting read is answered busy (the dashboard retries, then says some panels could
   * not load), and new reads are too while the floor does not fit. Never a read the machine cannot
   * hold.
   */
  private giveUp(head: Waiter): void {
    const waiters = this.queue.splice(0);
    const waited = Math.round(this.idleFor() / 1000);
    logLine(
      `[heavy-read] not enough free memory after ${waited}s: ${waiters.length} case reads answered busy (${this.numbers(head.need, head.floor)})`,
    );
    this.idleRefusedAt = 0;
    this.heldSince = 0;
    this.gaveUp = true;
    for (const w of waiters) if (!w.signal.aborted) w.refuse();
  }

  /** Memory frees as GC runs, which no event announces: a head held back by the budget looks again. */
  private scheduleRecheck(): void {
    if (!this.budget || this.recheck || this.queue.length === 0) return;
    if (this.running >= this.limits.concurrency) return; // a finishing read drains it
    this.recheck = setTimeout(() => {
      this.recheck = null;
      this.drain();
    }, HEAVY_READ_BUDGET_RECHECK_MS);
    this.recheck.unref();
  }

  private refuse(res: Response): void {
    answerServerBusy(res, this.limits.retryAfterSeconds);
  }
}

export function mountHeavyReadGate(
  app: Express,
  gate: HeavyReadGate = new HeavyReadGate(),
  coalescer?: HeavyReadCoalescer,
): void {
  app.use("/cases/:id", function heavyReadGate(req: Request, res: Response, next: NextFunction) {
    if (req.method !== "GET" && req.method !== "HEAD") return next();
    const path = relPathOf(req);
    if (!isHeavyReadPath(path)) {
      if (gate.memoryWait) res.setHeader(READ_MEMORY_WAIT_HEADER, "1"); // #3626, light reads only
      return next();
    }
    const admit = (start: NextFunction): void => gate.admit(res, start, req.params.id, path);
    if (!coalescer) return admit(next);
    coalescer.handle(req, res, path, next, admit);
  });
}
