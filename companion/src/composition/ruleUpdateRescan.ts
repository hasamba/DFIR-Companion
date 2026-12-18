import { basename } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import type { AppOptions } from "./appOptions.js";
import type { RouteContext } from "../routes/context.js";
import type { ToolConfig } from "../integrations/tools/toolConfig.js";
import { createToolRunCache } from "../integrations/tools/toolProvenance.js";
import { ToolRunLedger, type ToolRunEntry } from "../integrations/tools/toolRunLedger.js";
import { logActivity } from "../analysis/activityLog.js";
import { getServerLogger } from "../logging/serverLogger.js";
import {
  locateScannedFile,
  readBaseline,
  rescanFileDelta,
  type RescanFileDeps,
} from "./ruleUpdateRescanFile.js";
import { forensicIds, ruleUpdateTag, stampNewRows } from "./ruleUpdateRescanStamp.js";
import { CaseClosedDuringRunError, assertStillOpen } from "../routes/caseCloseJobs.js";

const RESCAN = "rule-update re-scan";

/**
 * The rule-update re-scan job (#3175). After the analyst updates a tool's rules and accepts the offer,
 * every case file that tool scanned before is scanned again, and only the matches it did not report
 * before are imported — through ingestStreamed, so they cross the same merge-all → tagger → demote
 * seam as any import. New forensic rows get a `rule-update:<date>` chip.
 *
 * One job per case and tool at a time; status is kept in memory for the dashboard to poll. Like a
 * drop-folder sweep, the job pushes no Undo checkpoint: a job-wide one could swallow an import the
 * analyst ran while it worked. Files are processed one at a time.
 */

export type RescanStatus = "running" | "done" | "failed";

export interface RescanJob {
  caseId: string;
  toolId: string;
  status: RescanStatus;
  tag: string;
  filesTotal: number;
  filesDone: number;
  /** Matches the tool had not reported before (delta records). */
  newMatches: number;
  /** New forensic-timeline rows those matches produced (marked with the tag). */
  newEvents: number;
  newIocs: number;
  /** Files whose bytes are no longer in the case. */
  missing: string[];
  /** Files whose earlier output could not be read or compared — their delta was withheld. */
  incomplete: string[];
  failed: { name: string; error: string }[];
  /** Deltas imported whose ledger update failed: the next re-scan may repeat them. */
  unrecorded: string[];
  startedAt: string;
  finishedAt?: string;
  error?: string;
}

export interface RescanDeps {
  store: CaseStore;
  options: AppOptions;
  ingestStreamed: RouteContext["ingestStreamed"];
  runStateExclusive: RouteContext["runStateExclusive"];
}

const key = (caseId: string, toolId: string): string => `${caseId}\u0000${toolId}`;

/** Which files were not re-scanned and why, bounded for one activity line. */
function skippedNames(job: RescanJob): string {
  const parts = [
    ...job.missing.map((n) => `${n}: no longer in the case`),
    ...job.incomplete.map((n) => `${n}: earlier output unreadable or not comparable`),
    ...job.failed.map((f) => `${f.name}: ${f.error.slice(0, 160)}`),
  ];
  const shown = parts.slice(0, 10).join("; ");
  return parts.length > 10 ? `${shown}; +${parts.length - 10} more` : shown;
}

/** The job's error when the case was closed mid-run (#3817): finished files stay imported. */
function closedStop(j: RescanJob): string {
  return (
    `The case was closed or archived while the ${RESCAN} ran, so it stopped: ${j.filesDone} of ` +
    `${j.filesTotal} file(s) were re-scanned before the close and the rest were not. Reopen the case to re-scan them.`
  );
}

/** What one file contributed to the job. */
interface FileOutcome {
  skipped?: "missing" | "incomplete";
  failed?: string;
  newMatches?: number;
  newEvents?: number;
  newIocs?: number;
  unrecorded?: boolean;
}

function folded(j: RescanJob, name: string, o: FileOutcome): Partial<RescanJob> {
  return {
    filesDone: j.filesDone + 1,
    newMatches: j.newMatches + (o.newMatches ?? 0),
    newEvents: j.newEvents + (o.newEvents ?? 0),
    newIocs: j.newIocs + (o.newIocs ?? 0),
    missing: o.skipped === "missing" ? [...j.missing, name] : j.missing,
    incomplete: o.skipped === "incomplete" ? [...j.incomplete, name] : j.incomplete,
    failed: o.failed !== undefined ? [...j.failed, { name, error: o.failed }] : j.failed,
    unrecorded: o.unrecorded ? [...j.unrecorded, name] : j.unrecorded,
  };
}

export function createRuleUpdateRescan(deps: RescanDeps) {
  const jobs = new Map<string, RescanJob>();

  function status(caseId: string, toolId: string): RescanJob | null {
    return jobs.get(key(caseId, toolId)) ?? null;
  }

  function isRunning(caseId: string, toolId: string): boolean {
    return status(caseId, toolId)?.status === "running";
  }

  /** Start the job; `release` (the case's ingest admission) is called when it ends, however it ends. */
  function start(caseId: string, cfg: ToolConfig, entries: ToolRunEntry[], release: () => void): RescanJob {
    const job: RescanJob = {
      caseId,
      toolId: cfg.id,
      status: "running",
      tag: ruleUpdateTag(),
      filesTotal: entries.length,
      filesDone: 0,
      newMatches: 0,
      newEvents: 0,
      newIocs: 0,
      missing: [],
      incomplete: [],
      failed: [],
      unrecorded: [],
      startedAt: new Date().toISOString(),
    };
    jobs.set(key(caseId, cfg.id), job);
    void run(job, cfg, entries).finally(release);
    return job;
  }

  // The job record is replaced, never edited: each step writes a new copy into the map.
  function put(k: string, patch: (j: RescanJob) => Partial<RescanJob>): RescanJob {
    const prev = jobs.get(k) as RescanJob;
    const next = { ...prev, ...patch(prev) };
    jobs.set(k, next);
    return next;
  }

  async function run(job: RescanJob, cfg: ToolConfig, entries: ToolRunEntry[]): Promise<void> {
    const k = key(job.caseId, job.toolId);
    const runner = deps.options.toolRunner;
    let closed = false;
    try {
      if (!runner) throw new Error("external tools not configured");
      const fileDeps: RescanFileDeps = {
        store: deps.store,
        cfg,
        runner,
        teamMode: Boolean(deps.options.teamAuth),
        cache: createToolRunCache(),
      };
      for (const entry of entries) {
        // #3817: a case closed mid-run ends the whole job, not just this file.
        const outcome = await rescanOne(job, fileDeps, entry).catch((err: unknown): FileOutcome => {
          if (err instanceof CaseClosedDuringRunError) throw err;
          return { failed: (err as Error).message };
        });
        put(k, (j) => folded(j, entry.originalName, outcome));
      }
      put(k, () => ({ status: "done" }));
    } catch (err) {
      closed = err instanceof CaseClosedDuringRunError;
      put(k, (j) => ({ status: "failed", error: closed ? closedStop(j) : (err as Error).message }));
    } finally {
      const ended = put(k, () => ({ finishedAt: new Date().toISOString() }));
      // A closed case gets no activity line (#3817); the polled job status tells the analyst.
      if (!closed) await logOutcome(ended);
    }
  }

  async function rescanOne(
    job: RescanJob,
    fileDeps: RescanFileDeps,
    entry: ToolRunEntry,
  ): Promise<FileOutcome> {
    const { store, cfg } = fileDeps;
    // #3817: no tool starts for a case closed while the job ran. A file whose tool is already
    // running finishes its import, as a running import does (#2404).
    await assertStillOpen(store, job.caseId, RESCAN);
    const target = await locateScannedFile(store, job.caseId, entry);
    if (!target) return { skipped: "missing" };
    const baseline = await readBaseline(store, job.caseId, entry, target, cfg.maxOutputBytes);
    if (!baseline) return { skipped: "incomplete" };
    const delta = await rescanFileDelta(fileDeps, job.caseId, entry, target, baseline);
    if (!delta) return { skipped: "incomplete" };
    if (!delta.newRecords) return {};

    const rowStore = deps.options.stateStore;
    const before = rowStore ? await forensicIds(rowStore, job.caseId) : new Set<string>();
    const r = await deps.ingestStreamed(
      job.caseId,
      cfg.importKind,
      delta.text,
      `${basename(entry.originalName)}.${cfg.id}.rule-update.out`,
      undefined,
      { collectedBy: "companion", trigger: `tool:${cfg.id}:rule-update`, source: delta.source },
      entry.assetHost,
    );
    const newEvents = rowStore
      ? await deps.runStateExclusive(job.caseId, () =>
          stampNewRows(rowStore, job.caseId, before, r.storedName, job.tag),
        )
      : 0;
    const recorded = await new ToolRunLedger(store)
      .appendOutput(job.caseId, entry, r.storedName)
      .then(() => true)
      .catch((err: unknown) => {
        getServerLogger().warn(
          `[tools] ${job.caseId}: re-scan delta ${r.storedName} imported but not recorded — ${(err as Error).message}`,
          { caseId: job.caseId },
        );
        return false;
      });
    return { newMatches: delta.newRecords, newEvents, newIocs: r.addedIocs, unrecorded: !recorded };
  }

  async function logOutcome(job: RescanJob): Promise<void> {
    const skipped = job.missing.length + job.incomplete.length + job.failed.length;
    const detail =
      job.status === "failed"
        ? `rule-update re-scan with ${job.toolId} failed: ${job.error}`
        : `rule-update re-scan with ${job.toolId}: ${job.filesDone} file(s), ${job.newMatches} new match(es), ` +
          `${job.newEvents} new forensic event(s), ${job.newIocs} new IOC(s)` +
          (skipped ? `, ${skipped} file(s) not re-scanned (${skippedNames(job)})` : "") +
          ` — tagged ${job.tag}`;
    await logActivity(deps.options.activityLogStore, deps.options.onActivity, job.caseId, {
      category: "import",
      action: "rule-update-rescan",
      detail,
      outcome: job.status === "failed" ? "error" : "success",
    }).catch(() => {
      /* the activity line is best effort */
    });
  }

  return { status, isRunning, start };
}

export type RuleUpdateRescan = ReturnType<typeof createRuleUpdateRescan>;
