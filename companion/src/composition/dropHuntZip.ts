/**
 * A Velociraptor hunt export dropped as a `.zip` (#2714). Until this, `.zip` was only a raw tool input
 * (SO-CRATES), so a hunt zip was never read. Now the central directory is listed first; if it holds
 * a hunt (analysis/veloHuntLayout.ts), only the members to import are read — streamed from disk,
 * ZIP64 included — and nothing else is inflated. A zip that holds no hunt goes back to the tool
 * routing exactly as before.
 *
 * - One member failing never stops the rest. A failed member is extracted to
 *   `_failed/<zip relpath minus .zip>/<member>` with its reason in drop-log.txt, so the analyst can
 *   drop just that file back in.
 * - The zip goes to `_processed/` when at least one member imported (this run or an interrupted
 *   earlier one), else to `_failed/` — the sweep's usual move, from the outcome returned here.
 * - A crash or restart mid-zip resumes from the ledger (composition/dropHuntZipLedger.ts).
 * - Refused, never read or extracted: unsafe names (traversal, absolute, drive, `:`, control
 *   characters, reserved Windows names), symlink and encrypted members, duplicate names, a member
 *   whose compression ratio marks it as a bomb. A total to import over HUNT_ZIP_MAX_TOTAL_BYTES
 *   refuses the whole zip.
 * - A member over DFIR_DROP_MAX_BYTES is staged on disk and handed to the drop streamer (Velociraptor
 *   JSON Lines, cloud exports, Plaso — #2336, #2705); anything else that large fails, extracted.
 * - A member too large for the disk's free space minus its reserve is not staged (#3673): the zip stays
 *   in drop/ with its progress kept, and carries on once space is freed.
 */
import { basename, extname } from "node:path";
import type { DropFileStat } from "../analysis/dropScan.js";
import { appendDropLog, formatDropLogLines, type DropLogEntry } from "../analysis/dropLog.js";
import { huntSkipSummary, planHuntExports, type HuntPlan } from "../analysis/veloHuntLayout.js";
import { isSafeZipEntryPath } from "../analysis/caseRestore.js";
import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import { logLine } from "../logging/serverLogger.js";
import { openNoFollow } from "../storage/noFollowRead.js";
import { listZipMembers, openZip, type ZipFile, type ZipMember } from "../storage/zipMembers.js";
import { huntZipId, memberRetry, openHuntZipLedger, type HuntZipLedger } from "./dropHuntZipLedger.js";
import type { MemberOutcome } from "./dropHuntZipLedger.js";
import { failedMembersFolder, heldMembersFolder } from "./dropHuntExtract.js";
import { importHuntMember, type HuntMemberDeps } from "./dropHuntMember.js";
import type { DropOutcome } from "./dropBatch.js";
import type { ModelCallHooks } from "./importIngest.js";
import type { HuntProgress } from "./dropSweepProgress.js";
import type { HuntHeldStore } from "../analysis/huntHeldStore.js";
import { addCounts, type ImportCounts } from "../analysis/importNotification.js";
import { holdZipMembers } from "./dropHuntHold.js";

/** The most a hunt zip may inflate to across the members it imports (the zip-bomb bound). */
export const HUNT_ZIP_MAX_TOTAL_BYTES = 64 * 1024 ** 3;
/** Highest inflated-to-compressed ratio for one member past HUNT_ZIP_RATIO_MIN_BYTES. */
export const HUNT_ZIP_MAX_RATIO = 1000;
export const HUNT_ZIP_RATIO_MIN_BYTES = 1024 * 1024;
/** Non-hunt zips remembered so their central directory is not re-read every poll. */
const NOT_HUNT_MEMORY = 2000;

const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);

/** A `.zip` whose head is a zip local header — worth listing for a hunt. */
export function isZipCandidate(relpath: string, head: Buffer | undefined): boolean {
  return extname(relpath).toLowerCase() === ".zip" && !!head && head.subarray(0, 4).equals(ZIP_MAGIC);
}

export interface HuntZipDeps extends HuntMemberDeps {
  stateDir: (caseId: string) => string;
  /** Result files held over the size limits until the analyst decides (#2746). */
  held?: HuntHeldStore;
}

export interface HuntZipArgs {
  caseId: string;
  dropDir: string;
  fullPath: string;
  file: DropFileStat;
  modelCall?: ModelCallHooks;
  /** The zip's result-file count for the Jobs row (#2742); never called for a zip with none to import. */
  onProgress?: (p: HuntProgress) => void;
}

/** Null: not a hunt export — the caller routes the zip as it always has. */
export type HandleHuntZip = (args: HuntZipArgs) => Promise<DropOutcome | null>;

export function createHuntZipHandler(deps: HuntZipDeps): HandleHuntZip {
  const notHunt = new Set<string>();
  // Outcomes this process knows but may not have written (a ledger append failed), by archive id:
  // a retry in the same process never imports such a member twice.
  const remembered = new Map<string, Map<string, MemberOutcome>>();
  // Members waiting for disk space whose drop-log line is written (once per process, not per poll).
  const diskWaits = new Set<string>();
  return async (args) => {
    const key = `${args.fullPath}\0${args.file.size}\0${args.file.mtimeMs}`;
    if (notHunt.has(key)) return null;
    const handle = await openNoFollow(args.fullPath);
    try {
      let zip: ZipFile;
      let members: ZipMember[];
      try {
        zip = await openZip(handle);
        members = await listZipMembers(zip);
      } catch {
        remember(notHunt, key); // unreadable as a zip: the tool routing names whatever is wrong
        return null;
      }
      const run = prepareRun(members);
      if (!run) {
        remember(notHunt, key);
        return null;
      }
      return await processHunt(deps, args, zip, members, run, { remembered, diskWaits });
    } finally {
      await handle.close().catch(() => undefined); // never zip.close(): it closes this descriptor
    }
  };
}

function remember(set: Set<string>, key: string): void {
  if (set.size >= NOT_HUNT_MEMORY) set.clear();
  set.add(key);
}

interface HuntRun {
  plans: HuntPlan[];
  byName: Map<string, ZipMember>;
  refused: { name: string; reason: string }[];
}

/** Refuse unsafe members, plan the rest; null when the archive holds no hunt. */
function prepareRun(members: readonly ZipMember[]): HuntRun | null {
  const files = members.filter((m) => !m.dir);
  const counts = new Map<string, number>();
  for (const m of files) counts.set(m.name, (counts.get(m.name) ?? 0) + 1);
  const refused: HuntRun["refused"] = [];
  const byName = new Map<string, ZipMember>();
  for (const m of files) {
    const reason =
      m.refusal ??
      (counts.get(m.name)! > 1 ? "duplicate member name" : undefined) ??
      (isSafeZipEntryPath(m.name) ? undefined : "unsafe member name") ??
      bombReason(m);
    if (reason) refused.push({ name: m.name, reason: `${reason} — refused (security)` });
    else byName.set(m.name, m);
  }
  const plans = planHuntExports([...byName.keys()]);
  return plans.length ? { plans, byName, refused } : null;
}

function bombReason(m: ZipMember): string | undefined {
  const { uncompressedSize: size, compressedSize: packed } = m.entry;
  if (size < HUNT_ZIP_RATIO_MIN_BYTES) return undefined;
  return size / Math.max(1, packed) > HUNT_ZIP_MAX_RATIO ? "compression ratio of a zip bomb" : undefined;
}

async function processHunt(
  deps: HuntZipDeps,
  args: HuntZipArgs,
  zip: ZipFile,
  members: readonly ZipMember[],
  initial: HuntRun,
  memory: { remembered: Map<string, Map<string, MemberOutcome>>; diskWaits: Set<string> },
): Promise<DropOutcome> {
  const { remembered } = memory;
  const zipRel = args.file.relpath.replace(/\\/g, "/");
  const id = huntZipId(zipRel, args.file.size, members);
  const ledger = await openHuntZipLedger(deps.stateDir(args.caseId), id, {
    relpath: zipRel,
    size: args.file.size,
  });
  const memo = remembered.get(id) ?? new Map<string, MemberOutcome>();
  remembered.set(id, memo);
  for (const [name, o] of memo) if (!ledger.done.has(name)) ledger.done.set(name, o);
  // #2810: a run that already imported an artifact's per-client files keeps them for that artifact.
  const run: HuntRun = ledger.done.size
    ? { ...initial, plans: planHuntExports([...initial.byName.keys()], new Set(ledger.done.keys())) }
    : initial;
  const imports = run.plans.flatMap((p) => p.imports.map((i) => i.path));
  // The inflation bound measures the plan this run executes, after a resume chose it (#2810).
  const total = imports.reduce((n, name) => n + run.byName.get(name)!.entry.uncompressedSize, 0);
  if (total > HUNT_ZIP_MAX_TOTAL_BYTES) {
    return {
      ok: false,
      reason: `hunt export would inflate to ${Math.round(total / 1024 ** 3)} GB (> ${HUNT_ZIP_MAX_TOTAL_BYTES / 1024 ** 3} GB bound) — refused (security); unzip it and drop the per-client folders`,
    };
  }
  const log: DropLogEntry[] = [];
  const holds = deps.held
    ? await holdZipMembers({
        ...{ store: deps.held, caseId: args.caseId, dropDir: args.dropDir, zipRel, zip },
        ...{ plans: run.plans, byName: run.byName, ledger, log },
        ...{ freeSpace: deps.freeSpace, diskWaits: memory.diskWaits },
      })
    : { held: new Set<string>(), failedHolds: 0 };
  const now = imports.filter((n) => !holds.held.has(n));
  const waits = { all: memory.diskWaits, zipKey: id };
  const { fresh, interrupted } = await importMembers(
    deps,
    args,
    zip,
    run,
    now,
    ledger,
    log,
    zipRel,
    memo,
    waits,
  );
  for (const r of run.refused) {
    if (ledger.done.has(r.name)) continue;
    log.push({ status: "FAILED", relpath: `${zipRel}!${r.name}`, reason: r.reason });
    await ledger.record(r.name, { ok: false, reason: r.reason }).catch(() => undefined);
  }
  const skips = run.plans.flatMap((p) => p.skips);
  if (fresh && skips.length) {
    log.push({
      status: "SKIPPED",
      relpath: zipRel,
      reason: `Velociraptor hunt export: ${skips.length} member(s) not read — ${huntSkipSummary(skips)}`,
    });
  }
  if (log.length) {
    await appendDropLog(args.dropDir, formatDropLogLines(log, new Date().toISOString())).catch((e) =>
      logLine(`[drop] log append failed: ${(e as Error).message}`),
    );
  }
  if (interrupted) return { ok: false, deferred: interrupted }; // stays in drop/; the next sweep resumes
  if (holds.failedHolds) {
    // An oversized member could not be set aside in _held/: never imported, tried again next sweep.
    return { ok: false, deferred: `${holds.failedHolds} oversized result file(s) could not be set aside` };
  }
  remembered.delete(id);
  return outcome(imports, ledger.done, run.refused.length, zipRel);
}

/** Import every planned member not already in the ledger; true when this run did any work. */
async function importMembers(
  deps: HuntZipDeps,
  args: HuntZipArgs,
  zip: ZipFile,
  run: HuntRun,
  imports: readonly string[],
  ledger: HuntZipLedger,
  log: DropLogEntry[],
  zipRel: string,
  memo: Map<string, MemberOutcome>,
  waits: { all: Set<string>; zipKey: string },
): Promise<{ fresh: boolean; interrupted?: string }> {
  let fresh = false;
  const total = imports.length;
  // Handled = recorded in the ledger (or this process's memo), imported or failed; refusals are not imports.
  let handled = imports.filter((n) => ledger.done.has(n)).length;
  if (total) args.onProgress?.({ done: handled, total });
  let waiting: string | undefined; // a member waiting for disk space (#3673)
  for (const name of imports) {
    if (ledger.done.has(name)) continue;
    fresh = true;
    args.onProgress?.({ done: handled, total, current: name });
    const debug: ImportDebugRecorder = createImportDebugRecorder();
    const result = await importHuntMember(deps, {
      caseId: args.caseId,
      dropDir: args.dropDir,
      zipRelpath: zipRel,
      zip,
      member: run.byName.get(name)!,
      modelCall: args.modelCall,
      debug,
      retry: memberRetry(ledger, name), // #3901: a restart mid-member reuses its stored copy
    });
    const waitKey = `${waits.zipKey}\0${name}`;
    if ("deferred" in result) {
      // #3673: no room to stage it — not recorded, so the next sweep tries this member again; the
      // members after it still import, and the zip stays in drop/ until this one is done.
      if (!waits.all.has(waitKey)) {
        waits.all.add(waitKey);
        log.push({ status: "PENDING", relpath: `${zipRel}!${name}`, reason: result.deferred });
      }
      waiting = result.deferred;
      continue;
    }
    waits.all.delete(waitKey);
    const res: MemberOutcome = result;
    memo.set(name, res);
    args.onProgress?.({ done: ++handled, total });
    if (!res.ok) log.push({ status: "FAILED", relpath: `${zipRel}!${name}`, reason: res.reason });
    try {
      await ledger.record(name, res);
    } catch (e) {
      // Without a record a restart would import this member again: stop, keep the zip in drop/,
      // and let the next sweep resume (this process remembers the member meanwhile).
      const why = `could not record progress (${(e as Error).message}); the rest resumes on the next sweep`;
      logLine(`[drop] ${zipRel}: ${why}`);
      return { fresh, interrupted: why };
    }
  }
  return waiting ? { fresh, interrupted: waiting } : { fresh };
}

function outcome(
  imports: readonly string[],
  done: ReadonlyMap<string, MemberOutcome>,
  refused: number,
  zipRel: string,
): DropOutcome {
  const ok = imports.filter((n) => done.get(n)?.ok).length;
  const skipped = imports.filter((n) => done.get(n)?.skipped).length; // #2746 records: the analyst's call
  const held = imports.filter((n) => done.get(n)?.held).length; // #2755: in drop/_held/, the analyst's call
  const failed = imports.length - ok - skipped - held + refused;
  const where = `see drop-log.txt; failed members are in ${failedMembersFolder(zipRel)}/`;
  const notes = imports.flatMap((n) => {
    const o = done.get(n);
    return o?.ok && o.warning ? [`${n}: ${o.warning}`] : [];
  });
  const caveat = notes.length ? notes.join(" | ") : undefined;
  const heldNote = held
    ? `${held} result file(s) held over the size limit in ${heldMembersFolder(zipRel)}/ — Import anyway or Skip in the dashboard`
    : undefined;
  if (ok === 0 && failed === 0 && (skipped > 0 || held > 0))
    return {
      ok: true,
      counts: { added: 0, highCritical: 0 }, // nothing imported: a known zero (#2982)
      warning: heldNote ?? `all ${skipped} hunt result file(s) were over the size limit and skipped`,
    };
  if (ok === 0) {
    return {
      ok: false,
      reason: imports.length
        ? `no hunt result imported from ${basename(zipRel)} (${failed} failed — ${where})`
        : `hunt export holds no result file to import (${refused} member(s) refused)`,
    };
  }
  const summary = failed
    ? `${ok} of ${imports.length} hunt result file(s) imported, ${failed} failed — ${where}`
    : undefined;
  const warning = [summary, heldNote, caveat].filter(Boolean).join(" | ");
  const counts = memberCounts(imports, done);
  return { ok: true, ...(counts ? { counts } : {}), ...(warning ? { warning } : {}) };
}

/** The imported members' counts summed; unknown when any imported member has none (#2982). */
function memberCounts(
  imports: readonly string[],
  done: ReadonlyMap<string, MemberOutcome>,
): ImportCounts | undefined {
  const imported = imports.map((n) => done.get(n)).filter((o) => o?.ok);
  if (imported.some((o) => !o?.counts)) return undefined;
  return imported.reduce<ImportCounts | undefined>((sum, o) => addCounts(sum, o?.counts), undefined);
}
