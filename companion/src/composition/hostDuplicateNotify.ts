import { loadPendingHostDuplicates } from "../analysis/hostScopeLoad.js";
import { milestoneEvent, type NotificationEvent } from "../analysis/notifications.js";
import type { AppOptions } from "./appOptions.js";
import { currentGeneration, runInGenerationScope, staleCaseScope } from "../storage/caseIncarnation.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";

/**
 * When the import-time "Analysis on hold" check runs (#2584).
 *
 * The check (captureAnalysis.ts, notifyHostDuplicates) reads every host name the super-timeline
 * holds. That read is memoized until the rows change (#1881), but every import changes them, so a
 * check after every import was a whole super-timeline scan per file: O(n²) over a large drop, and,
 * because nothing awaits it, it overlapped the NEXT import — holding the SQLite reader threads and
 * the main thread while that import waited. On the SANS 504 S3 lab (3,872 small CloudTrail files)
 * it was the largest per-file cost growing with the case.
 *
 * So the import kicks are coalesced per case:
 *  - a check runs once the case has had no kick for the quiet period — a burst costs one check,
 *    after its last file;
 *  - a drop that never goes quiet is still checked once the oldest unchecked kick is the maximum
 *    wait old, so the dashboard is not stale until it ends;
 *  - one check per case at a time: a kick that lands during a check is checked by a later run,
 *    timed by the same two deadlines (never back-to-back scans);
 *  - per case incarnation (CaseKeyedMap): a deleted case's pending check never runs and its running
 *    check delivers nothing, and a same-id successor starts clean;
 *  - timers are unref'd, and dispose() (server shutdown) cancels everything pending and drops the
 *    result of anything running.
 *
 * The checks keep that schedule during an import and refresh the open dashboard each time, so the
 * panel shows the pairs while files are still landing. The PUSH to the analyst's channels waits:
 * it goes out only once the case has had no import job running, and no kick, for the settle window
 * (an Import-button upload is one job per file, so the case can look idle between two files). A set
 * found during an import is owed, and a cheap poll re-checks for the settled case. This replaced
 * pushing between files of a long drop, where analysts importing for hours got the hold message
 * over and over. A job stuck "running" cannot hold the push past the maximum hold.
 *
 * A set of pairs already pushed is not pushed again; pairs that clear and later come back are new.
 * The key is recorded only once the delivery returned, so a delivery that threw is tried again.
 *
 * The AI-synthesis gate itself is untouched: synthesize() still consults the real gate on every run.
 */

/** No kick for this long → the case's check runs. */
export const HOST_DUPLICATE_NOTIFY_QUIET_MS = 2_000;
/** The oldest unchecked kick waits at most this long, quiet or not (a check still in flight aside). */
export const HOST_DUPLICATE_NOTIFY_MAX_WAIT_MS = 60_000;
/** While an import is running, a due check is put off and re-tried this often. */
export const HOST_DUPLICATE_NOTIFY_IMPORT_POLL_MS = 5_000;
/** The case must have had no import running, and no kick, for this long before the push. */
export const HOST_DUPLICATE_NOTIFY_IMPORT_SETTLE_MS = 15_000;
/** A found set is pushed after this long even if an import job still looks active (a stuck job). */
export const HOST_DUPLICATE_NOTIFY_IMPORT_MAX_HOLD_MS = 6 * 60 * 60 * 1000;

/** Whether this delivery may go to the analyst's notification channels, or refreshes the dashboard only. */
export interface HostDuplicateDelivery {
  push: boolean;
}

export interface HostDuplicateNotifierDeps {
  casesRoot: () => string;
  /** Derive the hold notification for the case, or null when nothing is held. Runs in the case's scope. */
  check: (caseId: string) => Promise<NotificationEvent | null>;
  /** Send it. Called only while the case and the notifier are both still live. */
  deliver: (event: NotificationEvent, delivery: HostDuplicateDelivery) => void;
  /** True while the case has an import running: the push waits for it to end. Default: never. */
  importing?: (caseId: string) => boolean;
  quietMs?: number;
  maxWaitMs?: number;
  importPollMs?: number;
  importSettleMs?: number;
  importMaxHoldMs?: number;
  now?: () => number;
}

export interface HostDuplicateNotifier {
  /** Note that the case changed. Call from inside the case's scope, as resynthesizeInBackground does. */
  kick(caseId: string): void;
  /** Stop for good: clear every timer, ignore later kicks, deliver nothing still running. */
  dispose(): void;
}

interface SlotConfig {
  quietMs: number;
  maxWaitMs: number;
  importPollMs: number;
  importSettleMs: number;
  importing: (caseId: string) => boolean;
  now: () => number;
  casesRoot: () => string;
  /** Whether `importing` was given: without it the push never waits for imports. */
  importAware: boolean;
  importMaxHoldMs: number;
  /**
   * Run the check and deliver its result unless the notifier or this slot is gone meanwhile; the
   * push only when `push` allows it. True when a set of pairs was found that still owes a push.
   */
  run: (slot: CaseCheckSlot, push: boolean) => Promise<boolean>;
  /** The slot has nothing left to check: drop it from the map. */
  idle: (slot: CaseCheckSlot) => void;
}

/** One case incarnation's coalescing state: its deadlines, its timer and whether a check is running. */
class CaseCheckSlot {
  /** The oldest kick no check has started after yet; null when every kick is covered. */
  private pendingSince: number | null = null;
  private lastKickAt: number | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private running = false;
  private gone = false;
  /** When an import was last seen running; null until one is. */
  private importSeenAt: number | null = null;
  /** Since when a found set of pairs waits for the import to settle before it is pushed. */
  private owedSince: number | null = null;

  constructor(
    readonly caseId: string,
    readonly generation: string,
    private readonly config: SlotConfig,
  ) {}

  get live(): boolean {
    return !this.gone;
  }

  kick(): void {
    const at = this.config.now();
    this.pendingSince ??= at;
    this.lastKickAt = at;
    if (!this.running) this.arm();
  }

  /** The case was deleted, or the notifier stopped: nothing pending runs, nothing running delivers. */
  forget(): void {
    this.gone = true;
    this.clearTimer();
  }

  private clearTimer(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }

  private arm(): void {
    this.clearTimer();
    if (this.pendingSince === null || this.gone) return;
    const { quietMs, maxWaitMs, now } = this.config;
    const due = Math.min((this.lastKickAt ?? now()) + quietMs, this.pendingSince + maxWaitMs);
    this.schedule(Math.max(0, due - now()));
  }

  private schedule(ms: number): void {
    this.clearTimer();
    const timer = setTimeout(() => void this.fire(), ms);
    timer.unref?.();
    this.timer = timer;
  }

  /**
   * May the push go out now? Not while an import runs, nor within the settle window after the last
   * import seen or the last kick (every kick is evidence landing) — unless a found set has waited
   * the maximum hold, so a job stuck "running" cannot keep the analyst uninformed for good.
   */
  private pushAllowed(): boolean {
    const { importAware, importing, importSettleMs, importMaxHoldMs, now } = this.config;
    if (!importAware) return true;
    const at = now();
    if (this.owedSince !== null && at - this.owedSince >= importMaxHoldMs) return true;
    if (importing(this.caseId)) this.importSeenAt = at;
    const last = Math.max(this.importSeenAt ?? -Infinity, this.lastKickAt ?? -Infinity);
    return at - last >= importSettleMs;
  }

  private async fire(): Promise<void> {
    this.timer = null;
    if (this.gone || this.running) return;
    const push = this.pushAllowed();
    // Only an owed push is waiting and the import has not settled: a cheap look again later.
    if (this.pendingSince === null && !push) return this.schedule(this.config.importPollMs);
    this.running = true;
    this.pendingSince = null;
    let owed = false;
    try {
      owed = await this.config.run(this, push);
    } finally {
      this.running = false;
    }
    if (this.gone) return;
    const at = this.config.now();
    this.owedSince = owed ? (this.owedSince ?? at) : null;
    if (this.pendingSince !== null)
      this.arm(); // kicked while the check ran
    else if (owed) this.schedule(this.config.importPollMs);
    else this.config.idle(this);
  }
}

export function createHostDuplicateNotifier(deps: HostDuplicateNotifierDeps): HostDuplicateNotifier {
  let disposed = false;
  const slots = new CaseKeyedMap<CaseCheckSlot>(deps.casesRoot, (slot) => slot.forget());
  // The pairs last pushed per case incarnation, as an order-free key; absent when none are held.
  const lastPushed = new CaseKeyedMap<string>(deps.casesRoot);
  const inScope = <T>(slot: CaseCheckSlot, fn: () => T): T =>
    runInGenerationScope(deps.casesRoot(), slot.caseId, slot.generation, fn);

  async function run(slot: CaseCheckSlot, push: boolean): Promise<boolean> {
    // The incarnation is re-checked on both sides of the read: a case replaced meanwhile must never
    // be scanned or told on behalf of its predecessor.
    const stale = (): boolean => inScope(slot, () => staleCaseScope(slot.caseId) !== null);
    if (stale()) return false;
    let event: NotificationEvent | null = null;
    try {
      event = await inScope(slot, () => deps.check(slot.caseId));
    } catch {
      return false; // a side channel: a failed check is never an import failure
    }
    if (disposed || !slot.live || stale()) return false;
    if (!event) {
      inScope(slot, () => lastPushed.delete(slot.caseId));
      return false;
    }
    const key = [...event.lines].sort().join("\n");
    const fresh = inScope(slot, () => lastPushed.get(slot.caseId) !== key);
    const pushNow = push && fresh;
    try {
      deps.deliver(event, { push: pushNow });
      // Recorded only once handed over: a delivery that threw is pushed again by a later check.
      if (pushNow) inScope(slot, () => lastPushed.set(slot.caseId, key));
    } catch {
      /* notifications never break an import */
    }
    return fresh && !push;
  }

  function idle(slot: CaseCheckSlot): void {
    inScope(slot, () => {
      if (slots.get(slot.caseId) === slot) slots.delete(slot.caseId);
    });
  }

  const config: SlotConfig = {
    quietMs: deps.quietMs ?? HOST_DUPLICATE_NOTIFY_QUIET_MS,
    maxWaitMs: deps.maxWaitMs ?? HOST_DUPLICATE_NOTIFY_MAX_WAIT_MS,
    importPollMs: deps.importPollMs ?? HOST_DUPLICATE_NOTIFY_IMPORT_POLL_MS,
    importSettleMs: deps.importSettleMs ?? HOST_DUPLICATE_NOTIFY_IMPORT_SETTLE_MS,
    importMaxHoldMs: deps.importMaxHoldMs ?? HOST_DUPLICATE_NOTIFY_IMPORT_MAX_HOLD_MS,
    importAware: deps.importing !== undefined,
    importing: (caseId) => {
      try {
        return deps.importing?.(caseId) ?? false;
      } catch {
        return false; // a broken probe must not silence the hold forever
      }
    },
    now: deps.now ?? (() => Date.now()),
    casesRoot: deps.casesRoot,
    run,
    idle,
  };

  return {
    kick(caseId: string): void {
      // Old work of a deleted or replaced case (an import still finishing) kicks nothing (#1866).
      if (disposed || staleCaseScope(caseId) !== null) return;
      let slot = slots.get(caseId);
      if (!slot) {
        slot = new CaseCheckSlot(caseId, currentGeneration(deps.casesRoot(), caseId), config);
        slots.set(caseId, slot);
      }
      slot.kick();
    },
    dispose(): void {
      disposed = true;
      for (const slot of slots.values()) slot.forget();
      slots.clear();
      lastPushed.clear();
    },
  };
}

type HoldStores = Pick<
  AppOptions,
  | "stateStore"
  | "assetOverridesStore"
  | "hostDuplicateDismissalStore"
  | "velociraptorClientStore"
  | "superTimelineStore"
>;

/**
 * The "Analysis on hold" push for a case waiting on a merge decision, or null when none is pending.
 * The gate itself lives in synthesize(), but a case with AI disabled never reaches it — and that case
 * still needs to be told, so the same derivation runs here. Throws on a store failure; the notifier
 * swallows it (a notification is a side channel and never breaks an import).
 *
 * The per-channel `milestone` toggle defaults to TRUE because this may be the only push a blocked
 * case produces. An analyst can still opt a channel out; the dashboard badge remains the local
 * source of truth even when notifications are disabled or delivery fails.
 */
export async function hostDuplicateHoldEvent(
  options: HoldStores,
  caseId: string,
): Promise<NotificationEvent | null> {
  const dismissals = options.hostDuplicateDismissalStore;
  if (!dismissals || !options.stateStore || !options.assetOverridesStore) return null;
  const pending = await loadPendingHostDuplicates(
    {
      state: options.stateStore,
      assetOverrides: options.assetOverridesStore,
      dismissals,
      ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
      ...(options.superTimelineStore ? { superTimeline: options.superTimelineStore } : {}),
    },
    caseId,
  );
  if (!pending.length) return null;
  return milestoneEvent(
    caseId,
    `Analysis on hold: ${pending.length} possible duplicate host${pending.length === 1 ? "" : "s"}`,
    pending.map((p) => `• ${p.other} and ${p.canonical} may be the same machine`),
    new Date().toISOString(),
  );
}
