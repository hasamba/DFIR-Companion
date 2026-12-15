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
import { WorkTracker } from "../analysis/pendingWork.js";
import {
  HEAVY_READ_BUDGET_RECHECK_MS,
  HEAVY_READ_IDLE_HOLD_MS,
  HEAVY_READ_MEMORY_GIVE_UP_MS,
  gb,
  type HeavyReadBudget,
} from "./heavyReadMemoryBudget.js";
import { logLine } from "../logging/serverLogger.js";
import { HeavyReadCoalescer, relPathOf } from "./heavyReadCoalescer.js";

/** Heavy reads running at once, across every case. Two read workers, plus room for cheap cache hits. */
export const HEAVY_READ_CONCURRENCY = 4;
/** Heavy reads waiting for a slot before the next one is refused with 503. */
export const HEAVY_READ_QUEUE_LIMIT = 76;
/** What a refused client is told to wait, in seconds. */
export const HEAVY_READ_RETRY_AFTER_SECONDS = 2;
/** Safety net: the longest a disconnected request's slot waits for its abandoned work to settle. */
export const HEAVY_READ_ABANDONED_MAX_HOLD_MS = 120_000;
/** Marks a 503 as "busy, retry" (not a broken feature), so the dashboard knows to retry it. */
export const SERVER_BUSY_HEADER = "X-DFIR-Server-Busy";
export const SERVER_BUSY_ERROR = "server busy — retry shortly";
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

/** Whether a read may start now, and if so beside others or alone. */
type Admission = false | "shared" | "alone";

interface Waiter {
  start: (alone: boolean) => void;
  refuse: () => void;
  signal: AbortSignal;
  /** Estimated bytes it needs (0 without a budget). */
  need: number;
  /** What it needs alone, after the idle hold (#3625). */
  floor: number;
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
    if (!budget || !caseId) return this.enter(res, next, 0, 0);
    const fullOnly = path !== undefined && HEAVY_READ_FULL_ESTIMATE_PATHS.has(path);
    budget.estimate(caseId).then(
      (need) => this.enter(res, next, need, fullOnly ? need : budget.floor(need)),
      () => this.enter(res, next, Number.POSITIVE_INFINITY, Number.POSITIVE_INFINITY), // unknown: alone
    );
  }

  /** Whether a read needing `need` may start now, and how. */
  private admission(need: number, floor: number): Admission {
    if (!this.budget) return this.running < this.limits.concurrency ? "shared" : false;
    if (this.running === 0) {
      // An unknown size (the count failed) has no estimate to wait for: it starts, and runs alone.
      if (!Number.isFinite(need)) return "alone";
      if (this.budget.fits(need, 0)) return "shared";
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

  private enter(res: Response, next: NextFunction, need: number, floor: number): void {
    const signal = requestAbortSignal(res);
    if (signal.aborted) return; // the client is already gone: nothing to answer
    if (this.queue.length === 0) {
      const admitted = this.admission(need, floor);
      if (admitted) return this.start(res, next, need, floor, admitted === "alone");
      if (this.stillShort(need, floor)) return this.refuse(res);
    }
    if (this.queue.length >= this.limits.queueLimit) return this.refuse(res);
    const waiter: Waiter = {
      start: (alone) => this.start(res, next, need, floor, alone),
      refuse: () => this.refuse(res),
      signal,
      need,
      floor,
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

  private start(res: Response, next: NextFunction, need: number, floor: number, alone: boolean): void {
    const held = Number.isFinite(need) ? need : 0;
    if (alone && Number.isFinite(need) && this.idleRefusedAt > 0) {
      const waited = Math.round(this.idleFor() / 1000);
      logLine(
        `[heavy-read] starting a case read alone after waiting ${waited}s for memory (${this.numbers(need, floor)})`,
      );
    }
    this.idleRefusedAt = 0;
    this.gaveUp = false;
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
    work.run(next);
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
      const admitted = this.admission(head.need, head.floor);
      if (!admitted) {
        if (this.running === 0 && this.idleFor() >= this.limits.memoryGiveUpMs) return this.giveUp(head);
        if (this.budget && this.running < this.limits.concurrency) this.noteHeld(true, head);
        return this.scheduleRecheck();
      }
      this.queue.shift();
      head.start(admitted === "alone");
    }
    if (this.heldSince > 0) this.noteHeld(false); // the queue is empty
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
    const seconds = this.limits.retryAfterSeconds;
    res.setHeader("Retry-After", String(seconds));
    res.setHeader(SERVER_BUSY_HEADER, "1");
    res.status(503).json({ error: SERVER_BUSY_ERROR, retryAfterMs: seconds * 1000 });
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
