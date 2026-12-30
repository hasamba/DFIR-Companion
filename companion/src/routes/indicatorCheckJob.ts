// The background half of the indicator check (#4385): one run per case, its job in the Jobs panel,
// Cancel, and the record that is kept. A run always ends as done, cancelled or failed; a record left
// "running" by a stopped server is read as interrupted.

import { randomUUID } from "node:crypto";
import type { NextFunction, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import { runIndicatorCheck, type CheckDeps, type CheckOutcome } from "../analysis/indicatorCheckRun.js";
import {
  IndicatorCheckStore,
  type ForensicSeen,
  type IndicatorCheckRecord,
} from "../analysis/indicatorCheckStore.js";
import { ChangeLook } from "../analysis/indicatorCheckStale.js";
import { NO_LOSSES } from "../analysis/indicatorCheckLosses.js";
import type { ParsedIndicatorList } from "../analysis/indicatorList.js";
import { huntHeldStoreFor } from "../analysis/huntHeldStore.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import { logLine } from "../logging/serverLogger.js";
import type { RouteContext } from "./context.js";
import { isFrozenCase } from "./importCaseGuard.js";

/** One run of this server: what it has read so far, and the record it will leave. */
export class LiveCheck {
  readonly controller = new AbortController();
  rowsRead = 0;
  rowsTotal = 0;
  /** False while the case is closed: the result lives in memory only. */
  saved = false;
  jobId?: string;

  constructor(public record: IndicatorCheckRecord) {}

  progress(read: number, total: number): void {
    this.rowsRead = read;
    this.rowsTotal = total;
  }

  keep(record: IndicatorCheckRecord): void {
    this.record = record;
  }

  stored(saved: boolean): void {
    this.saved = saved;
  }

  queuedAs(jobId: string | undefined): void {
    this.jobId = jobId;
  }
}

export function checkDeps(ctx: RouteContext): CheckDeps | null {
  const { stateStore, superTimelineStore, dropStatusStore, iocWhitelistStore } = ctx.options;
  if (!stateStore) return null;
  return {
    stateStore,
    ...(superTimelineStore ? { superTimelineStore } : {}),
    ...(dropStatusStore ? { dropStatusStore } : {}),
    ...(iocWhitelistStore ? { iocWhitelistStore } : {}),
    heldFiles: async (caseId) => (await huntHeldStoreFor(ctx.store).load(caseId)).held.length,
  };
}

function startRecord(list: string, parsed: ParsedIndicatorList, author: string): IndicatorCheckRecord {
  return {
    version: 1,
    listText: list,
    values: parsed.values,
    unread: parsed.unread,
    unreadTotal: parsed.unreadTotal,
    run: {
      id: randomUUID(),
      at: new Date().toISOString(),
      author,
      status: "running",
      rowsForensic: 0,
      rowsSuperOnly: 0,
      changedDuringRun: false,
      superVersion: "",
      forensic: { digest: "", generation: -1, mark: "", changed: false },
      losses: NO_LOSSES,
    },
    results: [],
  };
}

function finishedRecord(record: IndicatorCheckRecord, out: CheckOutcome): IndicatorCheckRecord {
  return {
    ...record,
    run: {
      ...record.run,
      status: out.scan.cancelled ? "cancelled" : "done",
      rowsForensic: out.scan.rowsForensic,
      rowsSuperOnly: out.scan.rowsSuperOnly,
      changedDuringRun: out.changedDuringRun,
      superVersion: out.superVersion,
      forensic: out.forensic,
      losses: out.losses,
    },
    results: out.results,
  };
}

export class IndicatorCheckJobs {
  readonly store: IndicatorCheckStore;
  private readonly live: CaseKeyedMap<LiveCheck>;
  readonly changes: ChangeLook;

  constructor(private readonly ctx: RouteContext) {
    this.store = new IndicatorCheckStore(ctx.store);
    this.live = new CaseKeyedMap<LiveCheck>(
      () => ctx.store.casesRoot,
      (check) => check.controller.abort(),
    );
    this.changes = new ChangeLook({
      casesRoot: () => ctx.store.casesRoot,
      mayWrite: async (caseId) => !(await isFrozenCase(ctx.store, caseId)),
      keep: (caseId, runId, forensic) => this.keepSeen(caseId, runId, forensic),
    });
  }

  get(caseId: string): LiveCheck | undefined {
    return this.live.get(caseId);
  }

  private async keepSeen(caseId: string, runId: string, forensic: ForensicSeen): Promise<void> {
    const record = this.live.get(caseId)?.record ?? (await this.store.load(caseId));
    if (record?.run.id !== runId) return;
    const next = { ...record, run: { ...record.run, forensic } };
    // Read again with no wait before the save: a check started meanwhile owns the file.
    const live = this.live.get(caseId);
    if (live && live.record.run.id !== runId) return;
    live?.keep(next);
    await this.store.save(caseId, next);
  }

  /** The run in progress or last finished here; after a restart, the saved one. */
  async currentRunId(caseId: string): Promise<string | undefined> {
    return (this.live.get(caseId)?.record ?? (await this.store.load(caseId)))?.run.id;
  }

  /**
   * An add or promote pressed on the card names its run. One from a run that another check replaced
   * is refused in the same request that would write. Requests naming no run are not the card's.
   */
  readonly refuseOldRun = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const named: unknown = req.body?.indicatorRunId;
    if (req.method !== "POST" || named === undefined) return next();
    try {
      if (named === (await this.currentRunId(req.params.id))) return next();
      res.status(409).json({ error: "the list was checked again since; look at the new result first" });
    } catch (err) {
      next(err);
    }
  };

  /** Null when a check of this case is already running. */
  start(
    deps: CheckDeps,
    caseId: string,
    input: { list: string; parsed: ParsedIndicatorList; author: string },
  ): LiveCheck | null {
    if (this.live.get(caseId)?.record.run.status === "running") return null;
    const check = new LiveCheck(startRecord(input.list, input.parsed, input.author));
    this.live.set(caseId, check);
    void this.run(deps, caseId, check).catch((err: unknown) =>
      logLine(`[indicator-check] ${caseId}: ${(err as Error).message}`),
    );
    return check;
  }

  async cancel(caseId: string): Promise<boolean> {
    const check = this.live.get(caseId);
    if (!check || check.record.run.status !== "running") return false;
    check.controller.abort();
    if (check.jobId) await this.ctx.options.jobManager?.cancel(check.jobId);
    return true;
  }

  private async save(caseId: string, check: LiveCheck): Promise<void> {
    if (await isFrozenCase(this.ctx.store, caseId)) return check.stored(false);
    await this.store.save(caseId, check.record);
    check.stored(true);
  }

  private async run(deps: CheckDeps, caseId: string, check: LiveCheck): Promise<void> {
    const jobs = this.ctx.options.jobManager;
    let signal = check.controller.signal;
    try {
      const job = jobs?.register({
        caseId,
        kind: "indicator-check",
        label: `Indicator list check (${check.record.values.length} values)`,
        cancellable: true,
      });
      check.queuedAs(job?.jobId);
      if (job?.signal) signal = AbortSignal.any([signal, job.signal]);
      await job?.ready;
      await this.save(caseId, check);
      const out = await runIndicatorCheck(deps, {
        mayWrite: !(await isFrozenCase(this.ctx.store, caseId)),
        caseId,
        values: check.record.values,
        signal,
        onProgress: (read, total) => {
          check.progress(read, total);
          if (check.jobId) jobs?.progress(check.jobId, Math.min(read, total), total, "rows read");
        },
      });
      check.keep(finishedRecord(check.record, out));
      await this.save(caseId, check);
      if (check.jobId && !out.scan.cancelled) await jobs?.finish(check.jobId);
      this.logDone(caseId, check);
    } catch (err) {
      await this.fail(caseId, check, signal.aborted, err);
    }
  }

  private async fail(caseId: string, check: LiveCheck, cancelled: boolean, err: unknown): Promise<void> {
    const error = (err as Error).message;
    const status = cancelled ? "cancelled" : "failed";
    const run = { ...check.record.run, status, ...(cancelled ? {} : { error }) } as const;
    check.keep({ ...check.record, run });
    if (!cancelled && check.jobId) await this.ctx.options.jobManager?.fail(check.jobId, err);
    await this.save(caseId, check);
  }

  private logDone(caseId: string, check: LiveCheck): void {
    const { results, run } = check.record;
    const found = results.filter((r) => r.rows > 0).length;
    void logActivity(this.ctx.options.activityLogStore, this.ctx.options.onActivity, caseId, {
      category: "hunt",
      action: "indicator-check",
      actor: run.author,
      detail: `${results.length} value(s): ${found} matched, ${run.rowsForensic + run.rowsSuperOnly} row(s) searched (${run.status})`,
    });
  }
}
