/**
 * The review of a large drop (#4334): the sweep asks this gate which settled files may import. A drop over
 * DFIR_DROP_REVIEW_MB waits until its copy has stopped, is sampled by log type, and then waits for the
 * analyst, with no time limit. The files stay in drop/; analysis/dropReviewStore.ts holds what was decided.
 *
 * WHAT PASSES WITHOUT A QUESTION: a file already decided (this version of it), an import a restart
 * interrupted, a held hunt result that was released, and a drop under the limit.
 *
 * WHEN THE COPY HAS STOPPED is a best guess from two polls that see the same files. While files still
 * arrive, the finished ones wait too: otherwise the start of a large copy would import before the total
 * passes the limit. Under the limit that wait ends after COPY_WAIT_MS, so a steady trickle still imports.
 */
import { randomUUID } from "node:crypto";
import { lstat } from "node:fs/promises";
import { join, relative } from "node:path";
import type { DropFileStat, StuckDropFile } from "../analysis/dropScan.js";
import { goneDropRows } from "./dropPendingGone.js";
import { dropReviewType } from "../analysis/dropReviewTypes.js";
import {
  dropReviewStoreFor,
  filesByType,
  posixRel,
  sameVersion,
  totalBytes,
  type DropReviewState,
  type FileVersion,
  type ReviewFile,
} from "../analysis/dropReviewStore.js";
import { huntHeldStoreFor } from "../analysis/huntHeldStore.js";
import { planHuntExports } from "../analysis/veloHuntLayout.js";
import { milestoneEvent, type NotificationEvent } from "../analysis/notifications.js";
import { logActivityWithWarning } from "../analysis/activityLog.js";
import { appendDropLog, formatDropLogLines } from "../analysis/dropLog.js";
import { logLine, warnLine } from "../logging/serverLogger.js";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { AppOptions } from "./appOptions.js";
import type { DropOutcome } from "./dropBatch.js";
import type { DropInFlight } from "./dropInFlight.js";
import { sampleDropFile } from "./dropReviewRead.js";
import type { DiskBatchIngest, IngestDiskBatch } from "./importIngestBatch.js";

const MB = 1024 * 1024;
export const DEFAULT_DROP_REVIEW_MB = 2048;
export const COPY_WAIT_MS = 10 * 60 * 1000;
const SAMPLE_AT_ONCE = 8;
const CHANGED = "the file changed after it was reviewed; it goes back to the review";

/** DFIR_DROP_REVIEW_MB in bytes; 0 turns the review off. */
export function dropReviewLimitBytes(env: NodeJS.ProcessEnv = process.env): number {
  const raw = (env.DFIR_DROP_REVIEW_MB ?? "").trim();
  const mb = raw === "" ? DEFAULT_DROP_REVIEW_MB : Number(raw);
  return (Number.isFinite(mb) && mb >= 0 ? mb : DEFAULT_DROP_REVIEW_MB) * MB;
}

interface CaseMemory {
  /** When settled files started to wait for the rest of the copy. */
  waitingSince?: number;
  /** The files still arriving, and since when it is these same ones. */
  arriving?: { key: string; since: number };
  /** The settled drop of the last sweep: the list closes when the next one sees the same. */
  settled?: string;
  copying?: { files: number; bytes: number };
  /** The review stood open at the last sweep with this many later files. */
  late?: number;
  unreadable?: boolean;
}

export interface DropReviewDeps {
  store: CaseStore;
  options: Pick<AppOptions, "onDropStatus" | "activityLogStore" | "onActivity">;
  inFlight: Pick<DropInFlight, "versions">;
  resolveImportKind: (filename: string, text: string) => string;
  dispatchNotify: (event: NotificationEvent) => void;
}

export interface DropReviewGate {
  /** The settled files that may import now. */
  admit(
    caseId: string,
    dropDir: string,
    listing: readonly DropFileStat[],
    ready: readonly DropFileStat[],
    stuck: ReadonlyMap<string, StuckDropFile>,
  ): Promise<DropFileStat[]>;
  /** Asked right before a file is read: the outcome that leaves it waiting when it is not the reviewed version. */
  changed(caseId: string, dropDir: string, file: DropFileStat): Promise<DropOutcome | null>;
  /** The small-file batch, with the same check for each of its files. */
  guardBatch(dropDir: string, batch: DiskBatchIngest): DiskBatchIngest;
  /** Remember that the files a sweep let in and left in drop/ (they wait for a tool) need no review. */
  settle(caseId: string, dropDir: string, admitted: readonly DropFileStat[]): Promise<void>;
  /** A gzip was decompressed beside itself: the choice for the gzip covers the result. */
  published(caseId: string, dropDir: string, path: string): Promise<void>;
}

type Verdict = "pass" | "later" | "review" | "changed" | "new";

/** What is known about each file, by posix path. */
function verdictsOf(
  files: readonly DropFileStat[],
  state: DropReviewState,
  passes: readonly FileVersion[],
): Map<string, Verdict> {
  const decided = new Map(state.decisions.map((d) => [d.relpath, d]));
  const inReview = new Set(state.review?.files.map((f) => f.relpath));
  const free = new Map(passes.map((p) => [posixRel(p.relpath), p]));
  const verdict = (f: DropFileStat): Verdict => {
    const rel = posixRel(f.relpath);
    if (!isSafeDropRelpath(rel)) return "pass"; // no record can hold this name: it imports as before
    if (inReview.has(rel)) return "review";
    const d = decided.get(rel);
    if (d && sameVersion(d, f)) return d.state === "later" ? "later" : "pass";
    const p = free.get(rel);
    if (p && sameVersion(p, f)) return "pass";
    return d && !d.auto ? "changed" : "new";
  };
  return new Map(files.map((f) => [posixRel(f.relpath), verdict(f)]));
}

/**
 * An unzipped hunt folder is decided as one: its duplicate-copy plan needs every file. One with a file in
 * Later beside others goes back to the review whole, so it never waits unseen for the missing part.
 */
function wholeHunts(verdicts: Map<string, Verdict>): Map<string, Verdict> {
  const out = new Map(verdicts);
  for (const { members } of planHuntExports([...verdicts.keys()])) {
    const seen = new Set(members.map((m) => verdicts.get(m)));
    if (seen.has("later") && seen.size > 1) for (const m of members) out.set(m, "changed");
  }
  return out;
}

async function inBatches<T, R>(items: readonly T[], size: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  for (let i = 0; i < items.length; i += size)
    out.push(...(await Promise.all(items.slice(i, i + size).map(fn))));
  return out;
}

const versionOnDisk = async (dropDir: string, rel: string): Promise<DropFileStat | null> => {
  const st = await lstat(join(dropDir, rel)).catch(() => null);
  return st?.isFile() ? { relpath: rel, size: st.size, mtimeMs: st.mtimeMs } : null;
};

const size = (bytes: number): string =>
  bytes < 1024 * MB ? `${Math.ceil(bytes / MB)} MB` : `${(bytes / (1024 * MB)).toFixed(1)} GB`;

export function createDropReviewGate(deps: DropReviewDeps): DropReviewGate {
  const { store, options } = deps;
  const reviews = dropReviewStoreFor(store);
  const memory = new CaseKeyedMap<CaseMemory>(() => store.casesRoot);
  // The versions the running sweep let in under a decision: each is checked again right before its read.
  const decided = new CaseKeyedMap<ReadonlyMap<string, FileVersion>>(() => store.casesRoot);

  const note = (caseId: string, e: unknown): void =>
    logLine(`[drop] ${caseId}: the drop review could not be saved — ${(e as Error).message}`);

  const remember = (caseId: string, next: CaseMemory): void => {
    const was = memory.get(caseId);
    memory.set(caseId, next);
    reviews.setProgress(caseId, { ...(next.copying ? { copying: next.copying } : {}), late: next.late ?? 0 });
    const shown = (m?: CaseMemory): string => JSON.stringify([m?.copying, m?.late ?? 0, !!m?.unreadable]);
    if (shown(was) !== shown(next)) options.onDropStatus?.(caseId);
  };

  /** Forget what left drop/. Only a file the disk says is gone: a listing that missed it proves nothing. */
  const forgetGone = async (
    caseId: string,
    dropDir: string,
    state: DropReviewState,
    listing: readonly DropFileStat[],
  ): Promise<DropReviewState> => {
    const listed = new Set(listing.map((f) => posixRel(f.relpath)));
    const known = [...state.decisions, ...(state.review?.files ?? [])].map((f) => f.relpath);
    const missing = known.filter((r) => !listed.has(r));
    const gone = new Set(missing.length ? await goneDropRows(dropDir, missing) : []);
    if (!gone.size) return state;
    await reviews.forget(caseId, gone);
    const later = state.decisions.filter((d) => d.state === "later");
    if ([...later, ...(state.review?.files ?? [])].some((f) => gone.has(f.relpath)))
      options.onDropStatus?.(caseId); // the card shows these
    return reviews.load(caseId);
  };

  const announce = async (caseId: string, dropDir: string, files: readonly ReviewFile[]): Promise<void> => {
    const types = [...filesByType(files)].map(([id, f]) => `${dropReviewType(id).label}: ${f.length}`);
    const what = `${files.length} files (${size(totalBytes(files))}) wait for a review before the import`;
    const at = new Date().toISOString();
    logLine(`[drop] ${caseId}: ${what}`);
    deps.dispatchNotify(milestoneEvent(caseId, `Drop folder: ${what}`, types, at));
    await appendDropLog(
      dropDir,
      formatDropLogLines([{ status: "PENDING", relpath: "./", reason: `${what}: ${types.join(", ")}` }], at),
    ).catch((e: unknown) =>
      warnLine(`[drop] ${caseId}: drop-log.txt could not be written — ${(e as Error).message}`),
    );
    const lost = await logActivityWithWarning(options.activityLogStore, options.onActivity, caseId, {
      ...{ actor: "drop folder", category: "import", action: "drop-review-open" },
      detail: `${what} (${types.join(", ")})`,
    });
    if (lost) warnLine(`[drop] ${caseId}: ${lost}`);
    options.onDropStatus?.(caseId);
  };

  const openReview = async (
    caseId: string,
    dropDir: string,
    fresh: readonly DropFileStat[],
  ): Promise<void> => {
    const hunts = new Set(planHuntExports(fresh.map((f) => posixRel(f.relpath))).flatMap((p) => p.members));
    const files = await inBatches(fresh, SAMPLE_AT_ONCE, async (f) => {
      const rel = posixRel(f.relpath);
      if (hunts.has(rel)) return { ...f, relpath: rel, type: "velo-hunt", from: "", to: "" };
      return sampleDropFile(dropDir, f, deps.resolveImportKind);
    });
    await reviews.open(caseId, { id: randomUUID(), createdAt: new Date().toISOString(), files });
    await announce(caseId, dropDir, files);
  };

  /** The wait for files that still arrive: since when, and whether it is over. null when none arrive. */
  const copyWait = (
    was: CaseMemory,
    arriving: readonly DropFileStat[],
    large: boolean,
  ): { memory: CaseMemory; over: boolean } | null => {
    if (!arriving.length) return null;
    const now = Date.now();
    const key = JSON.stringify(arriving.map((f) => f.relpath).sort());
    const same = was.arriving?.key === key ? was.arriving : { key, since: now };
    const waitingSince = was.waitingSince ?? now;
    // Over when the same files only keep changing, and for a small drop after a fixed time. It stays over
    // while files arrive, so one log that never stops growing delays the others once, not each of them.
    const over = now - same.since >= COPY_WAIT_MS || (!large && now - waitingSince >= COPY_WAIT_MS);
    return { memory: { waitingSince, arriving: same }, over };
  };

  const admit: DropReviewGate["admit"] = async (caseId, dropDir, listing, ready, stuck) => {
    let state: DropReviewState;
    try {
      state = await forgetGone(caseId, dropDir, await reviews.load(caseId), listing);
    } catch (err) {
      if (!memory.get(caseId)?.unreadable)
        logLine(
          `[drop] ${caseId}: the drop review cannot be read, nothing imports — ${(err as Error).message}`,
        );
      remember(caseId, { unreadable: true });
      return [];
    }
    const limit = dropReviewLimitBytes();
    const passes = [
      ...(await deps.inFlight.versions(caseId)),
      ...(await huntHeldStoreFor(store).load(caseId)).approved,
    ];
    const live = listing.filter((f) => !stuck.has(f.relpath));
    const each = verdictsOf(live, state, passes);
    const verdicts = limit > 0 ? wholeHunts(each) : each;
    const of = (f: DropFileStat): Verdict | undefined => verdicts.get(posixRel(f.relpath));
    const passing = ready.filter((f) => of(f) === "pass");
    const fresh = live.filter((f) => of(f) === "new" || of(f) === "changed");
    const known = new Set(state.decisions.map((d) => d.relpath));
    const byDecision = passing.map((f) => ({ ...f, relpath: posixRel(f.relpath) }));
    decided.set(caseId, new Map(byDecision.filter((f) => known.has(f.relpath)).map((f) => [f.relpath, f])));
    if (state.review) {
      remember(caseId, { late: fresh.length });
      return passing;
    }
    const settledPaths = new Set(ready.map((f) => f.relpath));
    const settled = fresh.filter((f) => settledPaths.has(f.relpath));
    if (!fresh.length || limit <= 0) {
      remember(caseId, {});
      return [...passing, ...settled];
    }
    const was = memory.get(caseId) ?? {};
    const large = totalBytes(fresh) > limit || fresh.some((f) => of(f) === "changed");
    const arriving = fresh.filter((f) => !settledPaths.has(f.relpath));
    if (!settled.length && !large) {
      // Nothing waits yet; a wait that began for an earlier file goes on while files arrive.
      const { waitingSince, arriving: same } = was;
      remember(caseId, waitingSince ? { waitingSince, arriving: same } : {});
      return passing;
    }
    const wait = copyWait(was, arriving, large);
    const copying = large ? { copying: { files: fresh.length, bytes: totalBytes(fresh) } } : {};
    if (wait && !wait.over) {
      remember(caseId, { ...wait.memory, ...copying });
      return passing;
    }
    if (!large) {
      remember(caseId, wait?.memory ?? {});
      return [...passing, ...settled];
    }
    const stamp = JSON.stringify(settled.map((f) => [f.relpath, f.size, f.mtimeMs]));
    if (!settled.length || was.settled !== stamp) {
      remember(caseId, { settled: stamp, ...copying, ...wait?.memory });
      return passing;
    }
    await openReview(caseId, dropDir, settled);
    remember(caseId, {});
    return passing;
  };

  const isChanged = async (caseId: string, dropDir: string, relpath: string): Promise<boolean> => {
    const version = decided.get(caseId)?.get(posixRel(relpath));
    if (!version) return false;
    const now = await versionOnDisk(dropDir, relpath);
    return !!now && !sameVersion(now, version); // a file that is gone fails its own import, as before
  };

  /** A batch with a changed file stops before it starts: that file is asked for alone, and then waits. */
  const guarded =
    (dropDir: string, ingest: IngestDiskBatch): IngestDiskBatch =>
    async (caseId, batch, onFileDone) => {
      const checks = await inBatches(batch.files, SAMPLE_AT_ONCE, (f) =>
        isChanged(caseId, dropDir, f.relpath),
      );
      const at = checks.indexOf(true);
      if (at < 0) return ingest(caseId, batch, onFileDone);
      const rest = [batch.files[at], ...batch.files.filter((_, i) => i !== at)];
      return { results: [], rest, stop: "mismatch" };
    };

  return {
    admit,
    changed: async (caseId, dropDir, file) =>
      (await isChanged(caseId, dropDir, file.relpath)) ? { ok: false, deferred: CHANGED } : null,
    guardBatch: (dropDir, batch) => ({
      ...batch,
      ingestDiskBatch: guarded(dropDir, batch.ingestDiskBatch),
      ...(batch.ingestTextBatch ? { ingestTextBatch: guarded(dropDir, batch.ingestTextBatch) } : {}),
    }),
    settle: async (caseId, dropDir, admitted) => {
      if (dropReviewLimitBytes() <= 0) return;
      const now = await inBatches(admitted, SAMPLE_AT_ONCE, (f) => versionOnDisk(dropDir, f.relpath));
      const left = admitted.filter((f, i) => now[i] && sameVersion(now[i], f));
      await reviews.admit(caseId, left).catch((e: unknown) => note(caseId, e));
    },
    published: async (caseId, dropDir, path) => {
      const file = await versionOnDisk(dropDir, relative(dropDir, path));
      if (file) await reviews.admit(caseId, [file]).catch((e: unknown) => note(caseId, e));
    },
  };
}
