import { AsyncLocalStorage } from "node:async_hooks";
import type { AnalysisDelta } from "./responseSchema.js";
import type { InvestigationState } from "./stateTypes.js";
import type { WindowContext } from "./stateMerge.js";
import { getServerLogger } from "../logging/serverLogger.js";

/**
 * A merge session (#3676): a drop-folder run of small files merged into the case with ONE whole-case
 * load and ONE save, instead of one each.
 *
 * Inside a session, the first merge that needs the whole case loads it; that merge and every later
 * one is applied to the state the session HOLDS in memory, in file order, and nothing is saved until
 * the session's flush (analysis/caseMerge.ts `flushMergeSession`). A merge that can still go the
 * incremental way before anything is held commits as it always did.
 *
 * The session lives on the batch's own call chain (AsyncLocalStorage), so only the batch's importers
 * see it. While it is active they take the case's state lock through the session's own mutex — the
 * batch already holds the real lock for the whole hold (analysis/pipelineMergeSession.ts), so every
 * other writer (an analyst edit, enrichment, another route) waits for the flush.
 *
 * Side effects an importer would make AFTER its merge saved, outside the case state (the cloud
 * record ledger, cloud coverage), wait for the flush too: `afterSave` queues them while a state is
 * held and runs them in file order once the save landed. A failed flush drops them, so nothing
 * outside the case claims rows that were never saved.
 */

/** The last merge a session held: what a failed flush checks the case against. */
export interface HeldMerge {
  delta: Pick<AnalysisDelta, "timelineNote">;
  ctx: WindowContext;
  stamp: string;
}

export class MergeSession {
  /** The state merged so far and not saved; undefined until a merge takes the whole-case path. */
  state: InvestigationState | undefined;
  last: HeldMerge | undefined;
  /** The import labels (stored names) whose merges are held, in order. */
  readonly heldLabels: string[] = [];
  /** Merges held since the session opened, and whole-case loads it made (for the log and the bench). */
  held = 0;
  loads = 0;
  active = true;
  private readonly queued: { label: string; run: () => Promise<void> }[] = [];
  private readonly ledger = new Map<string, Set<string>>();
  private chain: Promise<unknown> = Promise.resolve();

  constructor(readonly caseId: string) {}

  /** Keep `next` as the session's state; `label` is the merge's import label. */
  hold(next: InvestigationState, merge: HeldMerge, label: string): void {
    this.state = next;
    this.last = merge;
    this.held++;
    if (!this.heldLabels.includes(label)) this.heldLabels.push(label);
  }

  /** True while a merge of the session is held and not saved. */
  holding(): boolean {
    return this.state !== undefined;
  }

  /**
   * Run `fn` once the held state is saved, or now when nothing is held (the merge before it
   * committed on its own). Queued work runs in the order it was queued.
   */
  async afterSave(label: string, fn: () => Promise<void>): Promise<void> {
    if (!this.holding()) return fn();
    this.queued.push({ label, run: fn });
  }

  /** Ledger identities a held file kept: later files of the session classify against them too. */
  noteLedger(entries: Iterable<{ key: string; payloadHash: string }>): void {
    for (const { key, payloadHash } of entries) {
      const set = this.ledger.get(key) ?? new Set<string>();
      set.add(payloadHash);
      this.ledger.set(key, set);
    }
  }

  /** The tentative ledger, for a classify inside the session. */
  ledgerKnown(): ReadonlyMap<string, ReadonlySet<string>> {
    return this.ledger;
  }

  /** The state lock's stand-in inside the session: one section at a time, in call order. */
  serialize<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.chain.then(fn, fn);
    this.chain = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  /** After the save landed: the queued work, in order. A failure is logged — the import is saved. */
  async runQueued(): Promise<void> {
    for (const q of this.queued.splice(0)) {
      await q
        .run()
        .catch((err: unknown) =>
          getServerLogger().warn(
            `[merge] ${this.caseId} ${q.label}: a step after the save failed — ${(err as Error)?.message ?? String(err)}`,
            { caseId: this.caseId },
          ),
        );
    }
  }

  /** After a failed save: drop the held state and every queued step. */
  discard(): void {
    this.state = undefined;
    this.last = undefined;
    this.queued.length = 0;
    this.ledger.clear();
  }

  /** After a successful flush: the next merge starts from the saved case again. */
  saved(): void {
    this.state = undefined;
    this.last = undefined;
    this.heldLabels.length = 0;
    this.ledger.clear();
  }
}

const als = new AsyncLocalStorage<MergeSession>();

/** The active session for `caseId` on this call chain, if any. */
export function currentMergeSession(caseId: string): MergeSession | undefined {
  const s = als.getStore();
  return s && s.active && s.caseId === caseId ? s : undefined;
}

/**
 * The state lock's stand-in on a merge hold's own call chain: the hold owns the case's lock, so the
 * importers inside it take the session's mutex instead. Undefined anywhere else.
 */
export function serializeInMergeHold<T>(caseId: string, fn: () => Promise<T>): Promise<T> | undefined {
  return currentMergeSession(caseId)?.serialize(fn);
}

/** Run `fn` on a call chain that sees `session`. */
export function runInMergeSession<T>(session: MergeSession, fn: () => Promise<T>): Promise<T> {
  return als.run(session, fn);
}

/**
 * A flush whose save did not land: every merge it held failed with it. `unknown`: the save threw and
 * the case could not be read to tell whether it committed — as for a single import, the files fail,
 * but rows of them may be in the case.
 */
export class MergeFlushError extends Error {
  constructor(
    readonly labels: readonly string[],
    readonly cause: unknown,
    readonly unknown = false,
  ) {
    super(cause instanceof Error ? cause.message : String(cause));
    this.name = "MergeFlushError";
  }
}
