import { readdir, readFile, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import { portableZipEntryPath, portableArchivePaths } from "../storage/portableFilename.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { isTransientCasePath } from "./caseTransientPaths.js";
import { isCaseSecretPath } from "./caseSecretPaths.js";
import { buildFromSettledCase, vanishedAs } from "./caseArchiveSettle.js";
import { caseNamedFilename } from "./caseFilename.js";
import { copyNumberedSuffix, writeBufferNewFile } from "./archiveNoClobber.js";
import { EXPORT_STAGING_DIRNAME, createStagingDir } from "../storage/exportStaging.js";
import { INVESTIGATION_DB_FILENAME } from "./stateStore.js";
import { asStateLoadCorruption } from "./stateLoadCorrupt.js";
import {
  CaseFileRefusedError,
  readCaseFile,
  withPinnedCaseFile,
  type CaseScope,
} from "../storage/caseFileRead.js";

// Where an archive stages the database snapshot it packages instead of the live file. Defined, with
// the stale-leftover sweep every export staging folder gets (#1851), in storage/exportStaging.ts.
export { EXPORT_STAGING_DIRNAME } from "../storage/exportStaging.js";

// ── CRC-32 via lookup table ────────────────────────────────────────────────
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (const b of buf) c = (CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8)) >>> 0;
  return (c ^ 0xffffffff) >>> 0;
}

// ── Minimal ZIP writer (DEFLATE, UTF-8 filenames) ─────────────────────────
function le16(buf: Buffer, off: number, v: number): void {
  buf.writeUInt16LE(v >>> 0, off);
}
function le32(buf: Buffer, off: number, v: number): void {
  buf.writeUInt32LE(v >>> 0, off);
}

function dosTime(d: Date): { t: number; dt: number } {
  return {
    t:
      ((d.getUTCHours() & 0x1f) << 11) |
      ((d.getUTCMinutes() & 0x3f) << 5) |
      ((d.getUTCSeconds() >> 1) & 0x1f),
    dt:
      (((d.getUTCFullYear() - 1980) & 0x7f) << 9) |
      (((d.getUTCMonth() + 1) & 0x0f) << 5) |
      (d.getUTCDate() & 0x1f),
  };
}

interface ZipEntry {
  nameBytes: Buffer;
  compressed: Buffer;
  rawLen: number;
  crc: number;
  t: number;
  dt: number;
  localOffset: number;
}

export function buildZip(files: Array<{ name: string; data: Buffer; mtime?: Date }>): Buffer {
  const entries: ZipEntry[] = [];
  const localChunks: Buffer[] = [];
  let offset = 0;

  for (const f of files) {
    const nameBytes = Buffer.from(f.name, "utf8");
    const compressed = deflateRawSync(f.data, { level: 6 });
    const crc = crc32(f.data);
    const { t, dt } = dosTime(f.mtime ?? new Date());

    const lh = Buffer.alloc(30 + nameBytes.length);
    le32(lh, 0, 0x04034b50); // local file header sig
    le16(lh, 4, 20); // version needed: 2.0
    le16(lh, 6, 0x800); // general flags: UTF-8
    le16(lh, 8, 8); // compression: DEFLATE
    le16(lh, 10, t);
    le16(lh, 12, dt);
    le32(lh, 14, crc);
    le32(lh, 18, compressed.length);
    le32(lh, 22, f.data.length);
    le16(lh, 26, nameBytes.length);
    le16(lh, 28, 0); // extra field length
    nameBytes.copy(lh, 30);

    entries.push({ nameBytes, compressed, rawLen: f.data.length, crc, t, dt, localOffset: offset });
    localChunks.push(lh, compressed);
    offset += 30 + nameBytes.length + compressed.length;
  }

  // Central directory
  const cdChunks: Buffer[] = [];
  for (const e of entries) {
    const cd = Buffer.alloc(46 + e.nameBytes.length);
    le32(cd, 0, 0x02014b50); // central dir sig
    le16(cd, 4, 20); // version made by
    le16(cd, 6, 20); // version needed
    le16(cd, 8, 0x800); // UTF-8 flag
    le16(cd, 10, 8); // DEFLATE
    le16(cd, 12, e.t);
    le16(cd, 14, e.dt);
    le32(cd, 16, e.crc);
    le32(cd, 20, e.compressed.length);
    le32(cd, 24, e.rawLen);
    le16(cd, 28, e.nameBytes.length);
    le16(cd, 30, 0); // extra field length
    le16(cd, 32, 0); // file comment length
    le16(cd, 34, 0); // disk number start
    le16(cd, 36, 0); // internal attributes
    le32(cd, 38, 0); // external attributes
    le32(cd, 42, e.localOffset);
    e.nameBytes.copy(cd, 46);
    cdChunks.push(cd);
  }

  const centralDir = Buffer.concat(cdChunks);
  const eocd = Buffer.alloc(22);
  le32(eocd, 0, 0x06054b50); // end-of-central-dir sig
  le16(eocd, 4, 0); // disk number
  le16(eocd, 6, 0); // disk with central dir
  le16(eocd, 8, entries.length);
  le16(eocd, 10, entries.length);
  le32(eocd, 12, centralDir.length);
  le32(eocd, 16, offset); // central dir offset
  le16(eocd, 20, 0); // comment length

  return Buffer.concat([...localChunks, centralDir, eocd]);
}

// ── Archive manifest ───────────────────────────────────────────────────────
export interface ArchiveManifest {
  caseId: string;
  archivedAt: string;
  format: "zip";
  /**
   * One entry per file in the archive. `path` is the entry's own path inside the archive (minus
   * the `<caseId>/` prefix every entry carries), so a checksum here can be verified against the
   * extracted file. `originalPath` is present ONLY when the two differ — when the on-disk name
   * held something Windows refuses and the entry name had to be rewritten. Nothing is renamed
   * invisibly.
   */
  files: Array<{ path: string; sha256: string; bytes: number; originalPath?: string }>;
  totalFiles: number;
  totalBytes: number;
}

export interface ArchiveResult {
  archivePath: string;
  manifest: ArchiveManifest;
}

export interface ArchiveDeps {
  /** Returns relative paths of all files inside the case dir (recursive). */
  scanFiles?: (caseDir: string) => Promise<string[]>;
  readFile?: (absPath: string) => Promise<Buffer>;
  writeFile?: (absPath: string, data: Buffer) => Promise<void>;
}

/**
 * The on-disk filename for a case's plain (unencrypted) ZIP archive:
 * `"<caseId> - <name> (no password).zip"`, or just `"<caseId> (no password).zip"` when the case
 * has no distinct name. The "(no password)" marker keeps it visually unambiguous next to an
 * encrypted `.dfircase` archive of the same case. A long name is shortened to fit (#2769). A
 * `copyNumber` above 1 names a later copy: `"<caseId> - <name> (no password) (2).zip"` (#2787).
 */
export function zipArchiveFilename(caseId: string, name: string | null | undefined, copyNumber = 1): string {
  return caseNamedFilename(caseId, name, copyNumberedSuffix(" (no password).zip", copyNumber));
}

// Default recursive file scanner for the real filesystem.
async function defaultScanFiles(dir: string): Promise<string[]> {
  const paths: string[] = [];
  async function walk(abs: string, rel: string): Promise<void> {
    const entries = await readdir(abs, { withFileTypes: true });
    for (const e of entries) {
      // A write in progress, not case content. The app keeps writing to a case while it is being
      // archived — closing it lands a SQLite commit that deletes the rollback journal — so readdir
      // routinely lists a name the read below no longer finds, which took the whole archive down
      // with a raw ENOENT 500 (#1442). Same rule, same reason and same list as the encrypted
      // export: what counts as transient (and what deliberately does not) is caseTransientPaths.ts.
      // A path that vanishes without matching there makes the whole archive build again (#2784).
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (isTransientCasePath(childRel) || isCaseSecretPath(childRel)) continue; // never archived (#3336)
      if (e.isDirectory()) {
        await walk(join(abs, e.name), childRel);
      } else {
        paths.push(childRel);
      }
    }
  }
  await walk(dir, "");
  return paths;
}

/**
 * Create a ZIP archive of the case directory.
 *
 * Writes `<casesRoot>/<zipArchiveFilename(caseId, caseName)>` atomically (a temp
 * file published under the first free name — `... (2).zip` when that one exists,
 * #2787 — or written directly when deps.writeFile is provided). The archive includes a `<caseId>/archive-manifest.json` that
 * lists every file with its SHA-256 and byte size so integrity can be
 * verified offline.
 *
 * Safe to call on an active case but intended for closed cases. Never removes
 * the original folder — the caller decides what to do afterward.
 *
 * `caseDirOverride` lets a caller pass an archive-aware resolved path (e.g.
 * `CaseStore.caseDir(caseId)`) instead of the default `<casesRoot>/<caseId>` —
 * needed so this still finds the case's files correctly if it's ever called
 * on a case that already lives under `_archived/`. The output archive itself
 * always lands directly in `casesRoot`, never inside `_archived/`.
 */
export async function archiveCase(
  casesRoot: string,
  caseId: string,
  deps: ArchiveDeps = {},
  caseName?: string,
  caseDirOverride?: string,
): Promise<ArchiveResult> {
  const caseDir = caseDirOverride ?? join(casesRoot, caseId);

  const scan = deps.scanFiles ?? defaultScanFiles;
  // Every case file is read from ONE judged handle (#1846): a name swapped for a link — at the file or
  // at a folder above it — or a FIFO fails the archive instead of shipping another case's file.
  const scope: CaseScope = { casesRoot, caseDir };
  const read = deps.readFile ?? ((p: string) => readCaseFile(scope, p));
  // The default write is ATOMIC (write to a unique temp file, then publish it), so a
  // crash (power loss, OOM kill, disk full mid-write) never leaves a partially-written ZIP as the
  // only copy of a case. Plain fs.writeFile opens with O_TRUNC and streams in chunks; a crash
  // mid-stream leaves a truncated, unopenable archive. This is the same protection atomicWrite
  // gives state files, adapted for a binary Buffer (atomicWrite's string path would utf8-corrupt
  // bytes). Every other write in the data-integrity core (StateStore, BackupManager, CaseStore)
  // already routes through atomicWrite; archiveCase was the outlier — its own JSDoc claimed
  // atomicity the previous default did NOT provide.
  // #2787: the default write also never replaces an existing archive — an earlier ZIP of a case with
  // the same id and name keeps its file, and this one takes the next free " (2)" name. An injected
  // writeFile (tests) gets the base name.
  const write = async (data: Buffer): Promise<string> => {
    if (!deps.writeFile) {
      return writeBufferNewFile(casesRoot, (n) => zipArchiveFilename(caseId, caseName, n), data);
    }
    const p = join(casesRoot, zipArchiveFilename(caseId, caseName));
    await deps.writeFile(p, data);
    return p;
  };

  // #2784: built from a folder that held still. A background write that adds or removes a file
  // mid-build (an analysis-run record's pending.json) runs the whole build again from a fresh walk —
  // the file is never quietly left out (caseArchiveSettle.ts). The ZIP is written once, at the end.
  const { zipData, manifest } = await buildFromSettledCase(
    `[archive] case=${caseId}`,
    async () => {
      const relPaths = await scan(caseDir);
      return { value: await snapshotAndPackage(scope, caseId, relPaths, read), relPaths };
    },
    () => scan(caseDir),
  );
  const archivePath = await write(zipData);
  return { archivePath, manifest };
}

async function snapshotAndPackage(
  scope: CaseScope,
  caseId: string,
  relPaths: string[],
  read: (path: string) => Promise<Buffer>,
): Promise<PackagedArchive> {
  const { casesRoot, caseDir } = scope;
  // #1454: the live database runs in WAL mode, so its committed rows can sit in the -wal sidecar
  // (not case content, and never archived) while any reader has the file open. A raw copy of the
  // .sqlite file alone would be missing them. The archive carries a VACUUM INTO snapshot instead —
  // one consistent standalone file — exactly as the encrypted export does.
  //
  // #2247: only a database the walk saw is snapshotted. One that APPEARS after the walk (a legacy JSON
  // case migrated by a dashboard load, which does not take the state lock) shows up in the settle
  // re-walk, and the archive is built again with it (#2784). A REPLACED database (backup restore) is
  // kept out by the caller holding the case's state lock (routes/caseLifecycle.ts).
  const dbRel = `state/${INVESTIGATION_DB_FILENAME}`;
  const snapshot = relPaths.includes(dbRel)
    ? await withPinnedCaseFile(scope, join(caseDir, dbRel), () =>
        snapshotDatabase(casesRoot, caseId, caseDir),
      ).catch(refusedAs(dbRel))
    : null;
  try {
    return await packageArchive(caseId, caseDir, relPaths, read, snapshot, dbRel);
  } finally {
    if (snapshot) await rm(snapshot.staging, { recursive: true, force: true }).catch(() => undefined);
  }
}

// A refusal names the case-relative file and fails the whole archive: an archive that silently drops
// a file is the one outcome it must never produce, and one that ships another case's file is worse.
function refusedAs(rel: string): (err: unknown) => never {
  return (err: unknown) => {
    if (err instanceof CaseFileRefusedError) {
      throw new Error(
        `"${rel}": ${err.kind} detected in case directory — refusing to include in archive (security)`,
      );
    }
    throw err;
  };
}

interface DatabaseSnapshot {
  staging: string;
  path: string;
}

// The snapshot, or null when the case has no database file (a case never written to, or a test
// harness whose fake scanner lists a path that is not on disk).
async function snapshotDatabase(
  casesRoot: string,
  caseId: string,
  caseDir: string,
): Promise<DatabaseSnapshot | null> {
  const liveDbPath = join(caseDir, "state", INVESTIGATION_DB_FILENAME);
  if (!(await stat(liveDbPath).catch(() => null))) return null;
  const staging = await createStagingDir(join(casesRoot, EXPORT_STAGING_DIRNAME), `${caseId}-`);
  const path = join(staging, INVESTIGATION_DB_FILENAME);
  try {
    const snapshotted = await caseSqliteWorker.request<boolean>({
      op: "backupDatabase",
      dbPath: liveDbPath,
      targetPath: path,
    });
    if (!snapshotted) throw new Error(`case database vanished while archiving: ${liveDbPath}`);
    return { staging, path };
  } catch (err) {
    await rm(staging, { recursive: true, force: true }).catch(() => undefined);
    // #2794: a damaged store names the case and the file, as GET /cases/:id/state does.
    throw asStateLoadCorruption(err, caseId, "read");
  }
}

interface PackagedArchive {
  zipData: Buffer;
  manifest: ArchiveManifest;
}

async function packageArchive(
  caseId: string,
  caseDir: string,
  relPaths: string[],
  read: (path: string) => Promise<Buffer>,
  snapshot: DatabaseSnapshot | null,
  dbRel: string,
): Promise<PackagedArchive> {
  const zipFiles: Array<{ name: string; data: Buffer }> = [];
  const manifestFiles: Array<{
    path: string;
    sha256: string;
    bytes: number;
    originalPath?: string;
  }> = [];
  let totalBytes = 0;

  // The caseId is filesystem-safe by construction (isValidCaseId), so this is a no-op for it; it
  // runs anyway so the whole entry name goes through one rule.
  const entryPrefix = portableZipEntryPath(caseId);
  // The SAME check the encrypted export runs, for the same reason and by the same code (#742).
  // This archive is the case's only copy in the delete-with-archive flow, so a name it drops
  // silently is evidence lost outright — the two writers must not disagree about which names are
  // safe. Resolved before a single byte is read, so a case that cannot be packaged says so
  // immediately instead of after hashing every file.
  //
  // Checked on the UNPREFIXED entry names: every entry sits under the same `entryPrefix`, so the
  // prefix can neither create a collision nor hide one. `archive-manifest.json` is reserved
  // because this writer generates one after the loop, and buildZip accepts a duplicate entry name
  // without complaint — the generated manifest would shadow a case file of that name in silence.
  const archivePathByRel = portableArchivePaths(relPaths, ["archive-manifest.json"], "archive");

  for (const rel of relPaths) {
    // The READ keeps the real on-disk name. Only the name written into the archive is rewritten.
    // The database is read from its snapshot, which this process just wrote into its own staging.
    const data =
      snapshot && rel === dbRel
        ? await readFile(snapshot.path)
        : await read(join(caseDir, rel))
            .catch(vanishedAs(rel)) // gone since the walk: the settle loop builds again (#2784)
            .catch(refusedAs(rel));
    const sha256 = createHash("sha256").update(data).digest("hex");
    const archivedRel = archivePathByRel.get(rel) ?? rel;
    zipFiles.push({ name: `${entryPrefix}/${archivedRel}`, data });
    manifestFiles.push({
      path: archivedRel,
      sha256,
      bytes: data.length,
      // Omitted, not set to undefined: an ordinary case's manifest JSON stays byte-identical to
      // the one this has always written.
      ...(archivedRel === rel ? {} : { originalPath: rel }),
    });
    totalBytes += data.length;
  }

  const manifest: ArchiveManifest = {
    caseId,
    archivedAt: new Date().toISOString(),
    format: "zip",
    files: manifestFiles,
    totalFiles: manifestFiles.length,
    totalBytes,
  };

  // Include the manifest inside the archive
  zipFiles.push({
    name: `${entryPrefix}/archive-manifest.json`,
    data: Buffer.from(JSON.stringify(manifest, null, 2), "utf8"),
  });

  return { zipData: buildZip(zipFiles), manifest };
}
