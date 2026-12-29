import { mkdir, readdir, stat, readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import { atomicWrite } from "./atomicWrite.js";
import { caseStateMark } from "./backupChangeMark.js";
import { SNAPSHOT_BINARY_STATE_FILES, SNAPSHOT_STATE_FILES } from "../analysis/investigationStateFiles.js";
import { caseSqliteWorker } from "../analysis/caseSqliteWorker.js";
import { INVESTIGATION_DB_FILENAME } from "../analysis/stateStore.js";
import type { CaseStore } from "./caseStore.js";
import { beginCaseWrite, withCaseWrite } from "./caseIncarnation.js";
import { TAGS_FILENAME, restoreTagsFromFile, tagsForBackup } from "../analysis/tagsDatabase.js";
import { captureSideFilePreimages, rollbackSideFiles, RestorePartialError } from "./backupRestoreRollback.js";
import {
  assertBackupFits,
  backupFreeBytes,
  BackupDiskSpaceError,
  type BackupFreeSpaceProbe,
} from "./backupDiskSpace.js";
export type BackupTrigger = "pre-synthesis" | "pre-import" | "scheduled" | "shutdown";

export interface BackupInfo {
  filename: string;
  createdAt: string;
  trigger: BackupTrigger;
  sizeBytes: number;
}

export interface BackupSummary {
  count: number;
  oldestAt: string | null;
  newestAt: string | null;
  totalBytes: number;
}

// Backups include a consistent SQLite snapshot (potentially many GB on large cases) and fire on every
// synthesis plus an hourly timer, so "keep everything" fills the disk. When the operator asks for
// unlimited (retain=0) we substitute this cap instead — raise DFIR_STATE_BACKUP_RETAIN for more.
export const RETAIN_FALLBACK_CAP = 100;

// A count cap does not bound disk: a single indexed case can be huge, so retain +
// preSynthRetain entries can still run to tens of GB per case (#295). 10 GiB is far above
// what a normal case ever reaches — it binds only on the runaway shape the cap exists to catch.
export const DEFAULT_MAX_BYTES = 10 * 1024 * 1024 * 1024;

export interface BackupConfig {
  /**
   * Max total backups to keep per case (DFIR_STATE_BACKUP_RETAIN, default 24). Always > 0: an
   * unlimited request (0, or a negative value clamped to 0) resolves to RETAIN_FALLBACK_CAP so
   * backups can never grow without bound.
   */
  retain: number;
  /** How many pre-synthesis backups to preserve on top of the total cap (DFIR_STATE_BACKUP_PRE_SYNTH_RETAIN, default 10). */
  preSynthRetain: number;
  /** Time-based backup interval in ms (DFIR_STATE_BACKUP_INTERVAL_MS, default 3 600 000 = 1 h). 0 = disabled. */
  intervalMs: number;
  /**
   * Max total bytes of backups to keep per case (DFIR_STATE_BACKUP_MAX_BYTES, default
   * DEFAULT_MAX_BYTES). 0 = no byte cap. Enforced per case rather than host-wide on purpose:
   * a global budget would delete one case's snapshots because a different case grew, which is
   * not a trade-off an investigator can predict. Host-level pressure is reported instead —
   * see the /diagnostics backups block and the DFIR_DISK_WARN_PCT check.
   */
  maxBytes: number;
}

/** What a prune pass did, so callers can log an overrun and diagnostics can report it. */
export interface BackupPruneResult {
  /** Backups actually unlinked by this pass. */
  deleted: number;
  /** Bytes remaining after the pass. */
  totalBytes: number;
  /** True when the survivors still exceed maxBytes because every one of them is exempt. */
  overBudget: boolean;
  /** Database copies with no manifest (and crashed snapshot temps) removed by this pass (#3179). */
  orphansRemoved: number;
}

export function resolveBackupConfig(env: NodeJS.ProcessEnv = process.env): BackupConfig {
  // Parse retain explicitly (as intervalMs does below) instead of leaning on `|| 24`, which swallows
  // a literal "0" as falsy. 0 — and any negative value, which clamps to 0 — is the operator asking
  // for unlimited; that resolves to the fallback cap. Blank or non-numeric still falls back to 24.
  const rawRetain = env.DFIR_STATE_BACKUP_RETAIN;
  const parsedRetain = rawRetain != null && rawRetain !== "" ? Number(rawRetain) : 24;
  const requestedRetain = Math.max(0, Number.isFinite(parsedRetain) ? parsedRetain : 24);
  // Normalise here, not at prune time, so config.retain is the effective cap everywhere it is read
  // — including the /diagnostics report, which would otherwise show 0 while 100 were being kept.
  const retain = requestedRetain === 0 ? RETAIN_FALLBACK_CAP : requestedRetain;
  const preSynthRetain = Math.max(0, Number(env.DFIR_STATE_BACKUP_PRE_SYNTH_RETAIN) || 10);
  const rawInterval = env.DFIR_STATE_BACKUP_INTERVAL_MS;
  const intervalMs = Math.max(0, rawInterval != null && rawInterval !== "" ? Number(rawInterval) : 3_600_000);
  // Parsed explicitly like retain above: a literal "0" is the operator turning the byte cap off,
  // while blank or non-numeric must land on the default rather than NaN — every `total > NaN`
  // comparison is false, which would leave the cap silently disabled.
  const rawMaxBytes = env.DFIR_STATE_BACKUP_MAX_BYTES;
  const parsedMaxBytes = rawMaxBytes != null && rawMaxBytes !== "" ? Number(rawMaxBytes) : DEFAULT_MAX_BYTES;
  const maxBytes = Math.max(0, Number.isFinite(parsedMaxBytes) ? parsedMaxBytes : DEFAULT_MAX_BYTES);
  return { retain, preSynthRetain, intervalMs, maxBytes };
}

// Replace colons + dots with dashes so timestamps are safe on Windows filenames.
function safeTimestamp(iso: string): string {
  return iso.replace(/[:.]/g, "-");
}

// Reverse safeTimestamp: "2026-06-28T10-30-00-000Z" → "2026-06-28T10:30:00.000Z"
function unsafeTimestamp(safe: string): string {
  const tIdx = safe.indexOf("T");
  if (tIdx < 0) return safe;
  const after = safe.slice(tIdx + 1);
  const parts = after.split("-");
  if (parts.length < 4) return safe;
  return safe.slice(0, tIdx + 1) + parts[0] + ":" + parts[1] + ":" + parts[2] + "." + parts[3];
}

function backupFilename(createdAt: string, trigger: BackupTrigger): string {
  return `${safeTimestamp(createdAt)}_${trigger}.json`;
}

function binaryBackupFilename(manifestFilename: string, stateFilename: string): string {
  return `${manifestFilename.slice(0, -".json".length)}.${stateFilename}`;
}

interface BackupBundle {
  createdAt: string;
  trigger: BackupTrigger;
  files: Record<string, unknown>;
  // state filename -> sibling backup filename. Binary payloads stay out of this JSON so a large
  // database never crosses V8's string limit during backup or restore.
  binaryFiles?: Record<string, string>;
  /** What the state looked like when this backup started (backupChangeMark.ts); absent before #4351. */
  stateMark?: string;
}

function binaryBackupEntries(manifestFilename: string, bundle: BackupBundle): Array<[string, string]> {
  return Object.entries(bundle.binaryFiles ?? {}).map(([name, sidecar]) => {
    if (
      !(SNAPSHOT_BINARY_STATE_FILES as readonly string[]).includes(name) ||
      sidecar !== binaryBackupFilename(manifestFilename, name)
    ) {
      throw new Error(`backup contains an invalid binary sidecar reference: ${name}`);
    }
    return [name, sidecar];
  });
}

// Returns null if the name does not match the expected pattern.
function parseBackupFilename(filename: string): { createdAt: string; trigger: BackupTrigger } | null {
  const m = filename.match(/^(\d{4}-\d{2}-\d{2}T[\d-]+Z)_([a-z-]+)\.json$/);
  if (!m) return null;
  return { createdAt: unsafeTimestamp(m[1]), trigger: m[2] as BackupTrigger };
}

// A backup's database copy (group 1 = the manifest name without ".json"), or the snapshot temp the
// worker writes beside it (group 2). Same timestamp/trigger shape as parseBackupFilename.
const ORPHAN_SIDECAR_RE =
  /^(\d{4}-\d{2}-\d{2}T[\d-]+Z_[a-z-]+)\.investigation\.sqlite(\.snapshot-[0-9a-f-]+)?$/;

// Manifest paths (without ".json") of backups being built right now. Module-level, not per instance,
// so two BackupManagers for the same cases root never sweep each other's half-built copy (#3179).
const backupsInFlight = new Set<string>();

// Dependency injection surface so tests can swap out disk I/O.
export interface BackupManagerDeps {
  mkdir?: (path: string, opts: { recursive: boolean }) => Promise<unknown>;
  readdir?: (path: string) => Promise<string[]>;
  stat?: (path: string) => Promise<{ size: number; mtimeMs: number }>;
  readFile?: (path: string, enc: "utf8") => Promise<string>;
  unlink?: (path: string) => Promise<void>;
  atomicWrite?: (path: string, content: string) => Promise<void>;
  /** Free bytes on the backup disk (#3696); undefined = unknown, which never blocks a backup. */
  freeBytes?: BackupFreeSpaceProbe;
}

/** What the composition root adds to a restore. Kept apart from the fs seams above. */
export interface BackupManagerHooks {
  /**
   * Runs on the case's state dir after the backup is validated and before any live file is replaced.
   * The composition root passes Watson's roster fold, so a restore never rewinds a name it must mask.
   */
  beforeRestore?: (stateDir: string) => Promise<void>;
}

export class BackupManager {
  private readonly deps: Required<BackupManagerDeps>;
  private readonly beforeRestore: (stateDir: string) => Promise<void>;

  constructor(
    private readonly cases: CaseStore,
    readonly config: BackupConfig,
    deps: BackupManagerDeps & BackupManagerHooks = {},
  ) {
    this.deps = {
      mkdir: deps.mkdir ?? ((p, o) => mkdir(p, o)),
      readdir: deps.readdir ?? ((p) => readdir(p)),
      stat: deps.stat ?? ((p) => stat(p)),
      readFile: deps.readFile ?? ((p, e) => readFile(p, e)),
      unlink: deps.unlink ?? ((p) => unlink(p)),
      atomicWrite: deps.atomicWrite ?? atomicWrite,
      freeBytes: deps.freeBytes ?? backupFreeBytes,
    };
    this.beforeRestore = deps.beforeRestore ?? (async () => undefined);
  }

  backupDir(caseId: string): string {
    return join(this.cases.stateDir(caseId), "backups");
  }

  /**
   * Snapshot all present SNAPSHOT_STATE_FILES into a single bundle and write it to the backup dir.
   * Prunes the backup dir afterwards according to the configured retention policy; the prune's
   * outcome rides along on the result so the caller can log a byte-budget overrun.
   */
  async createBackup(
    caseId: string,
    trigger: BackupTrigger,
    now: string = new Date().toISOString(),
  ): Promise<BackupInfo & { prune: BackupPruneResult }> {
    // One admitted write (#1855): a delete waits for it, and a deleted or replaced case's late
    // backup is refused before its mkdir.
    return withCaseWrite(this.backupDir(caseId), () => this.createBackupAdmitted(caseId, trigger, now));
  }

  private async createBackupAdmitted(
    caseId: string,
    trigger: BackupTrigger,
    now: string,
  ): Promise<BackupInfo & { prune: BackupPruneResult }> {
    const dir = this.backupDir(caseId);
    await this.deps.mkdir(dir, { recursive: true });

    const stateDir = this.cases.stateDir(caseId);
    // Before the copy, never after it: a write that lands meanwhile must count as a change (#4351).
    const stateMark = await caseStateMark(stateDir);
    const filename = backupFilename(now, trigger);
    const binaryFiles: Record<string, string> = {};
    const writtenBinary: string[] = [];
    // The database copy is written before the manifest that lists it, so until the manifest lands it
    // looks like an orphan. Mark it in flight so a concurrent prune's sweep leaves it alone (#3179).
    const inFlightKey = join(dir, filename.slice(0, -".json".length));
    backupsInFlight.add(inFlightKey);
    let json: string;
    try {
      for (const name of SNAPSHOT_BINARY_STATE_FILES) {
        try {
          const sidecar = binaryBackupFilename(filename, name);
          const sourcePath = join(stateDir, name);
          const sidecarPath = join(dir, sidecar);
          if (name === INVESTIGATION_DB_FILENAME) {
            // #3696: refuse at once when the copy cannot fit, rather than after the worker has read
            // a multi-GB database for minutes and hit a full disk.
            await this.assertDatabaseFits(caseId, sourcePath, dir);
            const created = await caseSqliteWorker.request<boolean>({
              op: "backupDatabase",
              dbPath: sourcePath,
              targetPath: sidecarPath,
            });
            if (!created) continue;
          } else {
            await atomicWrite(sidecarPath, await readFile(sourcePath));
          }
          binaryFiles[name] = sidecar;
          writtenBinary.push(sidecar);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
        }
      }
      const hasDatabase = Boolean(binaryFiles[INVESTIGATION_DB_FILENAME]);
      const bundle: BackupBundle = {
        createdAt: now,
        trigger,
        files: await this.readStateFilesForBackup(stateDir, hasDatabase),
        ...(Object.keys(binaryFiles).length ? { binaryFiles } : {}),
        ...(stateMark ? { stateMark } : {}),
      };
      json = JSON.stringify(bundle);
      await this.deps.atomicWrite(join(dir, filename), json);
    } catch (err) {
      // Nothing lists a database copy without its manifest, so a leaked one would never be counted
      // or pruned (#3179). Remove every copy this attempt wrote.
      for (const sidecar of writtenBinary) {
        await unlink(join(dir, sidecar)).catch(() => {});
      }
      throw err;
    } finally {
      backupsInFlight.delete(inFlightKey);
    }

    let sizeBytes = Buffer.byteLength(json, "utf8");
    for (const sidecar of writtenBinary) {
      sizeBytes += (await stat(join(dir, sidecar))).size;
    }
    const prune = await this.pruneBackups(caseId);
    return { filename, createdAt: now, trigger, sizeBytes, prune };
  }

  // The JSON side files of a backup. A damaged one blocks the backup; the error names it (#3179).
  private async readStateFilesForBackup(
    stateDir: string,
    hasDatabase: boolean,
  ): Promise<Record<string, unknown>> {
    const files: Record<string, unknown> = {};
    for (const name of SNAPSHOT_STATE_FILES) {
      // Once SQLite is authoritative, the retained migration source must not be parsed and copied
      // into every backup. It can be near V8's string ceiling; the consistent database snapshot
      // is the complete current state. Pre-migration cases still back up the legacy JSON.
      if (name === "investigation.json" && hasDatabase) continue;
      // The tags live in the case database once migrated (#1874); the entry keeps its old name.
      if (name === TAGS_FILENAME) {
        const tags = await tagsForBackup(stateDir, (path) => this.deps.readFile(path, "utf8"));
        if (tags.present) files[name] = tags.value;
        continue;
      }
      let content: string;
      try {
        content = await this.deps.readFile(join(stateDir, name), "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
        continue; // File absent for this case — skip
      }
      try {
        files[name] = JSON.parse(content) as unknown;
      } catch (err) {
        throw new Error(`cannot back up case state: ${name} is not valid JSON (${(err as Error).message})`);
      }
    }
    return files;
  }

  // Removes database copies a crash left without their manifest, and crashed snapshot temps (#3179).
  // #3696: a crash mid-copy leaves a snapshot temp that the sweep in pruneBackups would remove, but
  // that sweep only runs after a backup succeeds. Without this, the leftover could fail every later
  // space check, so the case would never get a backup again. Sweep, then check once more.
  private async assertDatabaseFits(caseId: string, sourcePath: string, dir: string): Promise<void> {
    try {
      await assertBackupFits(sourcePath, dir, this.deps.freeBytes);
    } catch (err) {
      if (!(err instanceof BackupDiskSpaceError) || (await this.sweepOrphans(caseId)) === 0) throw err;
      await assertBackupFits(sourcePath, dir, this.deps.freeBytes);
    }
  }

  // Best effort, never throws; skips a copy whose backup is still being built.
  private async sweepOrphans(caseId: string): Promise<number> {
    const dir = this.backupDir(caseId);
    let entries: string[];
    try {
      entries = await this.deps.readdir(dir);
    } catch {
      return 0;
    }
    const present = new Set(entries);
    // A cheap first pass over the listing; each survivor is re-checked just before its unlink.
    const orphans: { name: string; stem: string; isTemp: boolean }[] = [];
    for (const name of entries) {
      const m = name.match(ORPHAN_SIDECAR_RE);
      if (!m || backupsInFlight.has(join(dir, m[1]))) continue;
      const isTemp = m[2] !== undefined;
      if (isTemp || !present.has(`${m[1]}.json`)) orphans.push({ name, stem: m[1], isTemp });
    }
    if (!orphans.length) return 0;
    let release: () => void;
    try {
      release = beginCaseWrite(dir); // #1855
    } catch {
      return 0;
    }
    let removed = 0;
    try {
      for (const { name, stem, isTemp } of orphans) {
        if (!(await this.stillOrphaned(dir, stem, isTemp))) continue;
        await this.deps.unlink(join(dir, name)).then(
          () => removed++,
          () => undefined, // held or already gone: the next prune retries
        );
      }
    } finally {
      release();
    }
    return removed;
  }

  // #3254: the listing can be stale by the time a copy is removed — a backup that finished in
  // between is no longer in flight and its manifest now exists. Order matters: a backup only moves
  // from in flight to done, so check in flight first, then the manifest. Only ENOENT is an orphan;
  // any other stat error keeps the copy (best effort — the next prune retries).
  private async stillOrphaned(dir: string, stem: string, isTemp: boolean): Promise<boolean> {
    if (backupsInFlight.has(join(dir, stem))) return false;
    if (isTemp) return true;
    try {
      await this.deps.stat(join(dir, `${stem}.json`));
      return false;
    } catch (err) {
      return (err as NodeJS.ErrnoException).code === "ENOENT";
    }
  }

  /**
   * Whether the case holds state its newest backup does not (#4351). A backup of any trigger counts: a
   * pre-synthesis copy of the same state is the same copy. False when there is nothing to back up;
   * true when the newest backup cannot be read, lost its database copy, or predates the mark.
   */
  async hasChangedSinceBackup(caseId: string): Promise<boolean> {
    const mark = await caseStateMark(this.cases.stateDir(caseId));
    if (mark === undefined) return false;
    const dir = this.backupDir(caseId);
    try {
      // The names start with the backup's time, so they sort by age.
      const newest = (await this.deps.readdir(dir)).filter(parseBackupFilename).sort().at(-1);
      if (!newest) return true;
      const bundle = JSON.parse(await this.deps.readFile(join(dir, newest), "utf8")) as BackupBundle;
      for (const [, sidecar] of binaryBackupEntries(newest, bundle)) {
        await this.deps.stat(join(dir, sidecar));
      }
      return bundle.stateMark !== mark;
    } catch {
      return true; // no backup folder yet, or a newest backup nobody could restore: make a good one
    }
  }

  /** List all backups for a case, newest first. */
  async listBackups(caseId: string): Promise<BackupInfo[]> {
    const dir = this.backupDir(caseId);
    let entries: string[];
    try {
      entries = await this.deps.readdir(dir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }

    const infos: BackupInfo[] = [];
    for (const name of entries) {
      const parsed = parseBackupFilename(name);
      if (!parsed) continue;
      try {
        const s = await this.deps.stat(join(dir, name));
        let sizeBytes = s.size;
        try {
          const bundle = JSON.parse(await this.deps.readFile(join(dir, name), "utf8")) as BackupBundle;
          for (const [, sidecar] of binaryBackupEntries(name, bundle)) {
            sizeBytes += (await this.deps.stat(join(dir, sidecar))).size;
          }
        } catch {
          // A legacy manifest has no binary sidecars. If a referenced sidecar disappeared, listing
          // still exposes the manifest; restore will report the missing file explicitly.
        }
        infos.push({ filename: name, ...parsed, sizeBytes });
      } catch {
        // File disappeared between readdir and stat — skip
      }
    }

    infos.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return infos;
  }

  /**
   * Restore a backup, all or nothing (#3187). Every check runs before any write; the bundled side
   * files are written first (each via atomicWrite, their old content captured), and the database is
   * replaced last in one atomic swap. On any failure the side files are put back and the error says
   * the case was left unchanged. If even that cannot be undone, a RestorePartialError lists the files
   * left restored and not restored. Returns the list of restored filenames.
   */
  async restoreBackup(caseId: string, filename: string): Promise<{ restored: string[] }> {
    if (!parseBackupFilename(filename)) throw new Error(`invalid backup filename: ${filename}`);

    const backupPath = join(this.backupDir(caseId), filename);
    let bundle: BackupBundle;
    try {
      const raw = await this.deps.readFile(backupPath, "utf8");
      bundle = JSON.parse(raw) as typeof bundle;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") throw new Error(`backup not found: ${filename}`);
      throw err;
    }

    for (const name of Object.keys(bundle.files ?? {})) {
      if (!(SNAPSHOT_STATE_FILES as readonly string[]).includes(name)) {
        throw new Error(`backup contains an invalid state file reference: ${name}`);
      }
    }
    // Validate every binary reference before replacing any live file.
    const binaryEntries = binaryBackupEntries(filename, bundle);
    const stateDir = this.cases.stateDir(caseId);
    const binaryRestores: Array<{ name: string; sidecarPath: string }> = [];
    for (const [name, sidecar] of binaryEntries) {
      try {
        const sidecarPath = join(this.backupDir(caseId), sidecar);
        await this.deps.stat(sidecarPath);
        if (name === INVESTIGATION_DB_FILENAME) {
          const check = await caseSqliteWorker.request<{ ok: boolean; message: string }>({
            op: "integrity",
            dbPath: sidecarPath,
          });
          if (!check.ok) throw new Error(`backup database failed integrity_check: ${check.message}`);
        }
        binaryRestores.push({ name, sidecarPath });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          throw new Error(`backup is incomplete: missing ${sidecar}`);
        }
        throw err;
      }
    }
    // A bundle without tags.json leaves the case's tags as they are (#1874). They live in the database
    // the restore replaces, so restoreDatabase settles the tag list on the new copy before it goes live
    // (the bundle's list, or the live one carried over) — one atomic swap, no window for a tag write.
    await this.beforeRestore(stateDir);
    const sideFiles = Object.entries(bundle.files ?? {});
    const replacesDatabase = binaryRestores.some(({ name }) => name === INVESTIGATION_DB_FILENAME);
    const legacy = replacesDatabase ? undefined : bundle.files?.["investigation.json"];
    if (legacy !== undefined && (!legacy || typeof legacy !== "object" || Array.isArray(legacy))) {
      throw new Error("legacy investigation backup is not a JSON object");
    }
    // All or nothing (#3187): capture the side files' old content, write the backup's side files,
    // then replace the database last. Any failure puts the side files back.
    const preimages = await captureSideFilePreimages(
      stateDir,
      sideFiles.map(([name]) => name),
      this.deps,
    );
    const written: string[] = [];
    const committed: string[] = [];
    try {
      for (const [name, content] of sideFiles) {
        // Keep JSON side files compact. A legacy pre-SQLite backup still writes investigation.json here.
        await this.deps.atomicWrite(join(stateDir, name), JSON.stringify(content));
        written.push(name);
      }
      await this.restoreDatabaseStep(caseId, stateDir, bundle, binaryRestores, legacy, committed);
    } catch (err) {
      const notUndone = await rollbackSideFiles(stateDir, written, preimages, this.deps);
      const restored = [...committed, ...notUndone];
      if (!restored.length) {
        throw new Error(`restore failed; the case was left unchanged: ${(err as Error).message}`, {
          cause: err,
        });
      }
      const all = [...binaryRestores.map(({ name }) => name), ...sideFiles.map(([name]) => name)];
      throw new RestorePartialError(
        restored,
        all.filter((name) => !restored.includes(name)),
        err,
      );
    }
    return { restored: [...binaryRestores.map(({ name }) => name), ...sideFiles.map(([name]) => name)] };
  }

  // The database part of a restore, run after the side files are in place. restoreDatabase is atomic
  // (the live file is untouched on failure); each step that did change the case lands in `committed`.
  private async restoreDatabaseStep(
    caseId: string,
    stateDir: string,
    bundle: BackupBundle,
    binaryRestores: ReadonlyArray<{ name: string; sidecarPath: string }>,
    legacy: unknown,
    committed: string[],
  ): Promise<void> {
    const bundleHadTags = Object.prototype.hasOwnProperty.call(bundle.files ?? {}, TAGS_FILENAME);
    for (const { name, sidecarPath } of binaryRestores) {
      if (name === INVESTIGATION_DB_FILENAME) {
        await caseSqliteWorker.request<boolean>({
          op: "restoreDatabase",
          sourcePath: sidecarPath,
          targetPath: join(stateDir, name),
          tags: bundleHadTags ? { bundle: bundle.files?.[TAGS_FILENAME] } : { carry: true },
        });
      } else {
        await atomicWrite(join(stateDir, name), await readFile(sidecarPath));
      }
      committed.push(name);
    }
    if (legacy === undefined) {
      // A bundle with tags.json but no database and no investigation.json keeps the live database,
      // whose tag table is the authority: it follows the restored file, in one transaction.
      if (bundleHadTags && !binaryRestores.some(({ name }) => name === INVESTIGATION_DB_FILENAME)) {
        await restoreTagsFromFile(stateDir);
      }
      return;
    }
    // A pre-SQLite backup restored over a migrated case must replace the current database too;
    // otherwise StateStore would keep serving the newer DB and silently ignore the restored JSON.
    // The tag table follows the restored tags.json (written with the side files) in the SAME
    // transaction, so a failed tag import leaves the database unchanged and the side files roll back.
    await caseSqliteWorker.request<void>({
      op: "restoreLegacyState",
      dbPath: join(stateDir, INVESTIGATION_DB_FILENAME),
      state: { ...(legacy as Record<string, unknown>), caseId },
      tagsPath: bundleHadTags ? join(stateDir, TAGS_FILENAME) : undefined,
    });
    committed.push(INVESTIGATION_DB_FILENAME);
  }

  /** Aggregate backup count + disk usage for a case. */
  async summary(caseId: string): Promise<BackupSummary> {
    const list = await this.listBackups(caseId);
    const totalBytes = list.reduce((s, b) => s + b.sizeBytes, 0);
    return {
      count: list.length,
      oldestAt: list.length > 0 ? list[list.length - 1].createdAt : null,
      newestAt: list.length > 0 ? list[0].createdAt : null,
      totalBytes,
    };
  }

  /**
   * Prune the backup dir in two passes.
   *
   * Count pass: keep the newest `retain` backups, plus the newest `preSynthRetain` pre-synthesis
   * backups, which are preserved on top of that cap so frequent scheduled or pre-import backups
   * can never crowd them out. The ceiling is `retain + preSynthRetain`; `retain` is always > 0
   * (see resolveBackupConfig), so the entry count is always bounded.
   *
   * Byte pass (#295): a bounded count is not a bounded size — 34 bundles of a few hundred MB is
   * still tens of GB. Whatever survived the count pass is walked oldest → newest, deleting until
   * the total fits `maxBytes`. Two entries are exempt: the newest backup overall (deleting it
   * would leave the case with no recovery point) and the newest pre-synthesis backup (the
   * rollback point the count pass exists to guarantee). Older pre-synthesis backups are NOT
   * exempt — if they were, `preSynthRetain` large snapshots could blow the budget on their own
   * and the cap would not be a cap. When only exempt entries remain and the total is still over,
   * nothing more is deleted and the result reports `overBudget` for the caller to surface.
   */
  async pruneBackups(caseId: string): Promise<BackupPruneResult> {
    const orphansRemoved = await this.sweepOrphans(caseId);
    const list = await this.listBackups(caseId); // newest first
    const doomed = new Set<string>();

    // ── Count pass ──
    // retain <= 0 is defensive: hand-built configs bypass resolveBackupConfig's normalisation.
    if (this.config.retain > 0 && list.length > this.config.retain) {
      const preSynth = list.filter((b) => b.trigger === "pre-synthesis");
      const protectedSet = new Set(preSynth.slice(0, this.config.preSynthRetain).map((b) => b.filename));

      // Walk newest → oldest: fill retain slots, skipping protected entries (they're kept regardless).
      let kept = 0;
      for (const b of list) {
        if (protectedSet.has(b.filename)) continue;
        if (kept < this.config.retain) kept++;
        else doomed.add(b.filename);
      }
    }

    // ── Byte pass ──
    const survivors = list.filter((b) => !doomed.has(b.filename)); // still newest first
    let totalBytes = survivors.reduce((s, b) => s + b.sizeBytes, 0);
    let overBudget = false;

    if (this.config.maxBytes > 0 && totalBytes > this.config.maxBytes) {
      const exempt = new Set<string>();
      if (survivors.length > 0) exempt.add(survivors[0].filename); // newest overall
      const newestPreSynth = survivors.find((b) => b.trigger === "pre-synthesis");
      if (newestPreSynth) exempt.add(newestPreSynth.filename);

      for (let i = survivors.length - 1; i >= 0 && totalBytes > this.config.maxBytes; i--) {
        const b = survivors[i];
        if (exempt.has(b.filename)) continue;
        doomed.add(b.filename);
        totalBytes -= b.sizeBytes;
      }
      overBudget = totalBytes > this.config.maxBytes;
    }

    let deleted = 0;
    const release = doomed.size ? beginCaseWrite(this.backupDir(caseId)) : () => undefined; // #1855
    for (const filename of doomed) {
      try {
        try {
          const bundle = JSON.parse(
            await this.deps.readFile(join(this.backupDir(caseId), filename), "utf8"),
          ) as BackupBundle;
          for (const [, sidecar] of binaryBackupEntries(filename, bundle)) {
            await this.deps.unlink(join(this.backupDir(caseId), sidecar)).catch(() => {});
          }
        } catch {
          // Malformed/vanished manifests are still removed below.
        }
        await this.deps.unlink(join(this.backupDir(caseId), filename));
        deleted++;
      } catch {
        // Best-effort: a file that's already gone is not an error
      }
    }
    release();
    return { deleted, totalBytes, overBudget, orphansRemoved };
  }
}
