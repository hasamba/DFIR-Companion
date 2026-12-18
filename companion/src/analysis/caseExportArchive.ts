import { readdir, readFile, rm, lstat } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { isValidCaseId, type CaseStore } from "../storage/caseStore.js";
import { isTransientCasePath } from "./caseTransientPaths.js";
import { isCaseSecretPath } from "./caseSecretPaths.js";
import { buildFromSettledCase, vanishedAs, type SettledBuild } from "./caseArchiveSettle.js";
import type { CaseMeta } from "../types.js";
import { createZip, type ZipEntry } from "./zipArchive.js";
import { portableArchivePaths } from "../storage/portableFilename.js";
import { encryptBuffer, decryptBuffer, readFormatVersion, CURRENT_FORMAT_VERSION } from "./caseEncryption.js";
import {
  ARCHIVE_MANIFEST_PATH,
  SOURCE_MANIFEST_PATH,
  parseArchiveManifest,
  provenanceOf,
  verifyArchiveManifest,
  type CaseArchiveProvenance,
} from "./caseArchiveManifest.js";
import { EXPORT_STAGING_DIRNAME, createStagingDir } from "../storage/exportStaging.js";
import { getAppVersion } from "../version.js";
import { caseSqliteWorker } from "./caseSqliteWorker.js";
import { INVESTIGATION_DB_FILENAME } from "./stateStore.js";
import { asStateLoadCorruption } from "./stateLoadCorrupt.js";
import { CaseFileRefusedError, readCaseFile, withPinnedCaseFile } from "../storage/caseFileRead.js";
import { restoreCaseZip, type CaseImportCounts, type RestoreCaseZipOptions } from "./caseRestore.js";
import { listCaseZipEntries, readCaseZipEntry } from "./caseZipReader.js";
import { copyNumberedSuffix } from "./archiveNoClobber.js";
import { BIDI_FILENAME_CHARS, caseNamedFilename } from "./caseFilename.js";

// Whole-case export/import (#54 follow-up): the entire case directory tree is zipped, then
// AES-256-GCM encrypted (via caseEncryption.ts) into a single `.dfircase` file that another
// DFIR Companion instance can restore byte-for-byte. Unlike the earlier JSON-snapshot export,
// this covers screenshots and raw imported evidence files too, not just derived state.

export const MIN_PASSWORD_LENGTH = 8;

// The restore half lives in caseRestore.ts (#1828); these stay importable from here.
export { CaseImportConflictError, isSafeZipEntryPath, type CaseImportCounts } from "./caseRestore.js";

/**
 * The filename for a case's `.dfircase` export: `"<caseId> - <name>.dfircase"`, or just
 * `"<caseId>.dfircase"` when the case has no distinct name set. Delete-with-encrypted-archive
 * writes it to disk (#2759), so a long name is shortened to fit (#2769). A `copyNumber` above 1
 * names a later copy beside an earlier one: `"<caseId> - <name> (2).dfircase"` (#2787).
 */
export function dfircaseFilename(caseId: string, name: string | null | undefined, copyNumber = 1): string {
  return caseNamedFilename(caseId, name, copyNumberedSuffix(".dfircase", copyNumber));
}

/**
 * Build the `Content-Disposition` value for downloading `filename` as an attachment.
 *
 * A filename here carries the case NAME, which is free text an analyst typed — routinely an em
 * dash, an accent, a non-Latin script. Interpolating that straight into the header made Node throw
 * ERR_INVALID_CHAR (it rejects any header value holding a character above U+00FF) and the export
 * route turned the throw into a bare 500, so every case whose name was not pure Latin-1 — the
 * seeded demo case among them — was simply un-exportable. Sanitizing the name harder is the wrong
 * cure: it silently mangles the filename for every analyst not working in English.
 *
 * RFC 6266 covers exactly this with two parameters: an ASCII-only `filename=` for clients that
 * don't implement `filename*`, and a percent-encoded `filename*=UTF-8''…` (RFC 5987) carrying the
 * real name for those that do. `filename*` is appended only when it can say something `filename=`
 * cannot, so an ASCII download keeps the byte-identical header it has always sent.
 */
export function attachmentContentDisposition(rawFilename: string): string {
  // Browsers prefer filename*, so a bidi control must not reach it either (#3851). caseNamedFilename
  // already strips them; this keeps a future free-text caller from bringing the reversal back.
  const filename = rawFilename.replace(BIDI_FILENAME_CHARS, "_");
  // Everything outside printable ASCII collapses to "_" — the same placeholder the case name
  // already uses for filesystem-unsafe characters. The quote and backslash go too: both are
  // stripped upstream, but a quote reaching this string would close it early and let a crafted
  // case name append header parameters of its own.
  const ascii = filename.replace(/[^\x20-\x7e]|["\\]/g, "_");
  const header = `attachment; filename="${ascii}"`;
  if (ascii === filename) return header;
  // RFC 5987's attr-char set excludes ' ( ) * , which encodeURIComponent leaves unescaped.
  const encoded = encodeURIComponent(filename).replace(
    /['()*]/g,
    (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return `${header}; filename*=UTF-8''${encoded}`;
}

// A case file the guard refused, named by its case-relative path. Anything else is rethrown as is.
function refusedAs(rel: string): (err: unknown) => never {
  return (err: unknown) => {
    if (err instanceof CaseFileRefusedError) {
      throw new Error(
        `${err.kind} detected in case directory at "${rel}" — refusing to include in export (security)`,
      );
    }
    throw err;
  };
}

/**
 * An ENOENT on a path the walk had just listed means the case was being written while it was being
 * packaged. The file is never quietly omitted — an archive that drops a case file while presenting
 * itself as complete is the one outcome a forensic export must never produce. The whole export is
 * built again from a fresh walk instead (#2784, caseArchiveSettle.ts); a folder that never holds
 * still fails with a message naming the file, never a bare "ENOENT ... lstat".
 */
const rethrowVanished = vanishedAs;

async function walkDir(dir: string, baseRel = ""): Promise<string[]> {
  const out: string[] = [];
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  for (const entry of entries) {
    const rel = baseRel ? `${baseRel}/${entry.name}` : entry.name;
    // A write in progress, not case content — the app keeps writing to a case while it is being
    // packaged, and readdir routinely lists a temp file that is renamed away before the lstat below
    // reaches it, which used to take the whole export down with a raw ENOENT 500. Skipping these by
    // name fixes it at the source: the archive never wanted them, and they would make the manifest
    // differ run to run. What counts as transient (and what deliberately does not) is
    // caseTransientPaths.ts — a path that vanishes without matching there still fails loudly.
    if (isTransientCasePath(rel) || isCaseSecretPath(rel)) continue; // a secret never leaves (#3336)
    // A one-shot export should FAIL LOUDLY on a symlink/hardlink, not silently drop it: this is a
    // security-sensitive export the analyst explicitly requested, and a planted link pointing
    // outside the case directory (e.g. screenshots/loot -> /etc/shadow) is itself a signal worth
    // surfacing, not something to quietly paper over into an incomplete-but-unannounced archive.
    // Matches the throw-hard posture of the TOCTOU re-check below, which catches the read-time race.
    if (entry.isSymbolicLink()) {
      throw new Error(
        `symlink detected in case directory at "${rel}" — refusing to include in export (security)`,
      );
    }
    if (entry.isDirectory()) {
      out.push(...(await walkDir(join(dir, entry.name), rel)));
      continue;
    }
    if (entry.isFile()) {
      // Hardlink guard: a hardlink is indistinguishable from a normal file via readdir's Dirent
      // (isSymbolicLink() is false for it too) — only lstat's nlink count reveals it. A file
      // legitimately written into the case directory (imports, screenshots, state) is always
      // nlink === 1, so a multiply-linked path here means some OTHER directory entry — anywhere
      // on the same filesystem, e.g. /etc/shadow — aliases this exact inode. Same exfiltration
      // vector as a symlink, just via a different mechanism.
      const st = await lstat(join(dir, entry.name)).catch(rethrowVanished(rel));
      if (st.nlink > 1) {
        throw new Error(
          `hardlink detected in case directory at "${rel}" — refusing to include in export (security)`,
        );
      }
      out.push(rel);
    }
  }
  return out;
}

export interface CaseExportOptions {
  /**
   * The app's per-case state mutex (createApp's runStateExclusive). Passing it makes the export a
   * critical section: every load→save the app performs through the same lock either completes
   * before the snapshot is taken or waits until the archive is built, so the export cannot capture
   * a case midway through one. Omitted in tests and by callers with no lock wired, which run
   * unserialized exactly as before.
   */
  runExclusive?: <T>(caseId: string, fn: () => Promise<T>) => Promise<T>;
}

/**
 * Build a `.dfircase` file: the whole case directory zipped, then AES-256-GCM encrypted with a
 * password-derived key. Throws if the case doesn't exist (no files under its directory).
 *
 * The archive is ONE generation of the case, not a walk of a moving target — see buildCaseArchive.
 */
export async function exportEncryptedCase(
  store: CaseStore,
  caseId: string,
  password: string,
  // Files generated for the archive rather than read from the case dir — currently the signed
  // chain-of-custody manifest (#231). Passed in rather than written into the case first, so
  // exporting never mutates the case it is exporting.
  extraEntries: ZipEntry[] = [],
  opts: CaseExportOptions = {},
): Promise<Buffer> {
  if (!isValidCaseId(caseId)) throw new Error(`invalid case id "${caseId}"`);
  const run = opts.runExclusive ?? (<T>(_id: string, fn: () => Promise<T>) => fn());
  return run(caseId, () => buildCaseArchive(store, caseId, password, extraEntries));
}

/**
 * The archive itself, built from a single case generation.
 *
 * The database is taken through SQLite's own snapshot path (the worker's backupDatabase, which is
 * VACUUM INTO plus an integrity_check) rather than copied as ordinary bytes. Copying the file while
 * a transaction is open could yield an archive whose database does not open at all — the one defect
 * an evidence archive cannot have — and reading the live file gave a database from one instant with
 * a manifest counted at another. Entity counts now come from that same snapshot, so what the
 * manifest claims and what the archive contains are the same generation by construction.
 *
 * Journal mode is DELETE (see caseTransientPaths.ts), so the database file alone is the complete
 * database: there is no -wal/-shm sidecar that could disagree with the snapshot.
 */
async function buildCaseArchive(
  store: CaseStore,
  caseId: string,
  password: string,
  extraEntries: ZipEntry[],
): Promise<Buffer> {
  const caseDir = store.caseDir(caseId);
  // Real on-disk relative paths, joined with "/" by walkDir on every platform. They are what the
  // reads below open, so they keep each file's name exactly as the filesystem spells it; the
  // separate, portable name each one takes inside the archive is portableArchivePaths' job (#675).
  // This used to rewrite every backslash to a forward slash here, which no filename separator ever
  // needed — walkDir already emits "/" — and which broke the one case it could affect: a Linux
  // file named "back\slash.bin" became the path "back/slash.bin", so the read looked inside a
  // directory that does not exist and the export died claiming the file had "disappeared while the
  // case was being packaged".
  //
  // #2784: every attempt is the walk, the snapshot and the reads together, from its own staging; a
  // file that came or went during one (an analysis-run record's pending.json) runs it again.
  return buildFromSettledCase(
    `[export] case=${caseId}`,
    async () => {
      const relPaths = await walkDir(caseDir);
      if (relPaths.length === 0) throw new Error(`case ${caseId} does not exist`);
      return buildOneAttempt(store, caseId, password, extraEntries, relPaths);
    },
    () => walkDir(caseDir),
  );
}

async function buildOneAttempt(
  store: CaseStore,
  caseId: string,
  password: string,
  extraEntries: ZipEntry[],
  firstWalk: string[],
): Promise<SettledBuild<Buffer>> {
  const caseDir = store.caseDir(caseId);
  const staging = await createStagingDir(join(store.casesRoot, EXPORT_STAGING_DIRNAME), `${caseId}-`);
  try {
    const scope = { casesRoot: store.casesRoot, caseDir };
    const generation = await snapshotGeneration(scope, caseId, firstWalk, staging);
    const value = await archiveGeneration(scope, caseId, password, generation, extraEntries, staging);
    return { value, relPaths: generation.relPaths };
  } finally {
    // The snapshot is a full copy of the case database, so it never outlives the request that
    // needed it — including when the export throws.
    await rm(staging, { recursive: true, force: true }).catch(() => {
      /* nothing left to clean */
    });
  }
}

const DB_REL = `state/${INVESTIGATION_DB_FILENAME}`;

// How many times the walk and the database snapshot are taken again when the database changed
// under them. One retry covers the case that made this necessary; the rest is margin.
const SNAPSHOT_ATTEMPTS = 3;

/** The file list and the database snapshot, taken from the same moment of the case. */
interface CaseGeneration {
  relPaths: string[];
  /** False when the case has no database, so there is nothing to substitute and nothing to count. */
  snapshotted: boolean;
}

/**
 * Snapshot the case database, and make sure the file list agrees with it.
 *
 * The database can appear while a case is being exported (#2244): opening the dashboard on a case
 * still in the legacy JSON format migrates it into SQLite, and that migration does not take the
 * export's state lock. The worker opens the live database by name, so the name is judged before and
 * after (#1846). A database that appeared, vanished or was replaced across that window is refused
 * as a "changed file" — and here the walk and the snapshot are then taken again, together. Retrying
 * the snapshot alone is not enough: a walk that missed the database would leave it out of the archive
 * while the manifest still counted it. Each accepted attempt passes every check; only a "changed
 * file" refusal is retried, and the last one still fails the export. Symlink, hardlink and other
 * refusals end the export at once.
 */
async function snapshotGeneration(
  scope: { casesRoot: string; caseDir: string },
  caseId: string,
  firstWalk: string[],
  staging: string,
): Promise<CaseGeneration> {
  const liveDbPath = join(scope.caseDir, DB_REL);
  const snapshotPath = join(staging, INVESTIGATION_DB_FILENAME);
  let relPaths = firstWalk;
  for (let attempt = 1; ; attempt++) {
    try {
      const snapshotted = await withPinnedCaseFile(scope, liveDbPath, () =>
        caseSqliteWorker.request<boolean>({
          op: "backupDatabase",
          dbPath: liveDbPath,
          targetPath: snapshotPath,
        }),
      );
      if (snapshotted === relPaths.includes(DB_REL)) return { relPaths, snapshotted };
      if (attempt >= SNAPSHOT_ATTEMPTS)
        throw new CaseFileRefusedError(
          "changed file",
          liveDbPath,
          "the database came or went during the export",
        );
    } catch (err) {
      const retryable = err instanceof CaseFileRefusedError && err.kind === "changed file";
      // #2794: a damaged store names the case and the file, as GET /cases/:id/state does.
      if (!retryable || attempt >= SNAPSHOT_ATTEMPTS)
        refusedAs(DB_REL)(asStateLoadCorruption(err, caseId, "read"));
    }
    relPaths = await walkDir(scope.caseDir);
    if (relPaths.length === 0) throw new Error(`case ${caseId} does not exist`);
  }
}

async function archiveGeneration(
  scope: { casesRoot: string; caseDir: string },
  caseId: string,
  password: string,
  { relPaths, snapshotted }: CaseGeneration,
  extraEntries: ZipEntry[],
  staging: string,
): Promise<Buffer> {
  // The consistent snapshot stands in for the live database in the archive.
  const snapshotPath = join(staging, INVESTIGATION_DB_FILENAME);
  const dbRel = DB_REL;

  const entries: ZipEntry[] = [];
  // `originalPath` appears only on an entry whose case-directory name could not be an archive
  // entry name unchanged — see portableArchivePaths. Its absence means the two are identical.
  const manifestFiles: Array<{ path: string; sha256: string; bytes: number; originalPath?: string }> = [];
  let totalBytes = 0;
  const archivePathByRel = portableArchivePaths(
    relPaths,
    [...extraEntries.map((e) => e.path), "archive-manifest.json"],
    "export",
  );
  const recordFile = (rel: string, data: Buffer): string => {
    const archivePath = archivePathByRel.get(rel) ?? rel;
    manifestFiles.push({
      path: archivePath,
      sha256: createHash("sha256").update(data).digest("hex"),
      bytes: data.length,
      ...(archivePath === rel ? {} : { originalPath: rel }),
    });
    totalBytes += data.length;
    return archivePath;
  };
  for (const rel of relPaths) {
    // The database enters the archive as its SNAPSHOT, never as the live file: the live bytes can
    // be mid-transaction, and they would also disagree with the counts below. The snapshot is one
    // this process just wrote into its own staging directory, so it needs no link re-check.
    if (snapshotted && rel === dbRel) {
      const data = await readFile(snapshotPath);
      entries.push({ path: recordFile(rel, data), data });
      continue;
    }
    const fullPath = join(scope.caseDir, rel);
    // The check and the read are ONE operation on ONE descriptor (storage/caseFileRead.ts). Reading
    // the path after checking it let a process controlling the case directory swap the approved file
    // — or a folder above it (#1846) — for a link and seal another file into the encrypted export.
    // The same open refuses a FIFO instead of hanging on it.
    // refusedAs rethrows anything that is not a refusal, so the ENOENT check has to come first: in
    // the other order a vanished file escaped as the raw "ENOENT ... lstat" 500 of #2784.
    const data = await readCaseFile(scope, fullPath).catch(rethrowVanished(rel)).catch(refusedAs(rel));
    entries.push({ path: recordFile(rel, data), data });
  }
  // Listed in archive-manifest.json alongside the case's own files, so a recipient checking the
  // archive's checksums sees the generated entries too.
  for (const entry of extraEntries) {
    entries.push(entry);
    manifestFiles.push({
      path: entry.path,
      sha256: createHash("sha256").update(entry.data).digest("hex"),
      bytes: entry.data.length,
    });
    totalBytes += entry.data.length;
  }
  const counts = countsFromEntries(entries);
  // Counted from the SNAPSHOT — the database that is actually in the archive. Counting the live one
  // described a case that had moved on since the bytes were captured, so a recipient verifying the
  // manifest against the archive could find fewer events than it claimed and reasonably conclude
  // evidence had been dropped. With no snapshot the archive holds no database, so there is none to
  // count: a database created after the snapshot found none is not in the archive (#2244).
  const databaseCounts = snapshotted
    ? await caseSqliteWorker.request<Record<string, number> | null>({
        op: "entityCounts",
        dbPath: snapshotPath,
        kinds: ["forensicTimeline", "findings", "iocs"],
      })
    : null;
  if (databaseCounts) {
    counts.forensicEvents = databaseCounts.forensicTimeline ?? counts.forensicEvents;
    counts.findings = databaseCounts.findings ?? counts.findings;
    counts.iocs = databaseCounts.iocs ?? counts.iocs;
  }
  const manifest = {
    caseId,
    exportedAt: new Date().toISOString(),
    generatedBy: getAppVersion(),
    counts,
    files: manifestFiles,
    totalFiles: manifestFiles.length,
    totalBytes,
  };
  entries.push({
    path: "archive-manifest.json",
    data: Buffer.from(JSON.stringify(manifest, null, 2), "utf8"),
  });

  return await encryptBuffer(createZip(entries), password);
}

function countLines(data: Buffer | undefined): number {
  if (!data) return 0;
  return data
    .toString("utf8")
    .split("\n")
    .filter((l) => l.trim().length > 0).length;
}

function countsFromEntries(entries: ZipEntry[]): CaseImportCounts {
  const invEntry = entries.find((e) => e.path === "state/investigation.json");
  let forensicEvents = 0;
  let findings = 0;
  let iocs = 0;
  if (invEntry) {
    try {
      const inv = JSON.parse(invEntry.data.toString("utf8")) as Record<string, unknown>;
      forensicEvents = Array.isArray(inv.forensicTimeline) ? inv.forensicTimeline.length : 0;
      findings = Array.isArray(inv.findings) ? inv.findings.length : 0;
      iocs = Array.isArray(inv.iocs) ? inv.iocs.length : 0;
    } catch {
      // malformed investigation.json — counts default to 0, import still proceeds
    }
  }
  return {
    forensicEvents,
    findings,
    iocs,
    captures: countLines(entries.find((e) => e.path === "metadata/captures.jsonl")?.data),
    imports: countLines(entries.find((e) => e.path === "metadata/imports.jsonl")?.data),
  };
}

function countsFromManifest(entry: ZipEntry | undefined): CaseImportCounts | null {
  if (!entry) return null;
  try {
    const counts = (JSON.parse(entry.data.toString("utf8")) as { counts?: unknown }).counts;
    if (!counts || typeof counts !== "object" || Array.isArray(counts)) return null;
    const record = counts as Record<string, unknown>;
    const keys: Array<keyof CaseImportCounts> = ["forensicEvents", "findings", "iocs", "captures", "imports"];
    if (!keys.every((key) => Number.isSafeInteger(record[key]) && Number(record[key]) >= 0)) {
      return null;
    }
    return {
      forensicEvents: Number(record.forensicEvents),
      findings: Number(record.findings),
      iocs: Number(record.iocs),
      captures: Number(record.captures),
      imports: Number(record.imports),
    };
  } catch {
    return null;
  }
}

export interface ImportEncryptedCaseOptions {
  targetCaseId?: string;
  beforePublish?: RestoreCaseZipOptions["beforePublish"];
}

export interface ImportEncryptedCaseResult {
  meta: CaseMeta;
  counts: CaseImportCounts;
  /** The container version the archive was written in, and the version this build writes. An
   * archive below the current version was encrypted under a weaker KDF (#672) — the caller shows
   * that to the analyst so they can re-export and upgrade it. Nothing here re-keys the archive:
   * v1 stays readable forever, by the rule in caseEncryption.ts. */
  formatVersion: number;
  currentFormatVersion: number;
  /** Where the archive came from, or null when it carried no usable manifest — an export from
   * before manifests, or one whose manifest does not parse. Non-null means every entry was checked
   * against it and matched; see caseArchiveManifest.ts for what that does and does not prove. */
  provenance: CaseArchiveProvenance | null;
}

/**
 * Restore a `.dfircase` file into a NEW case directory. Decrypts, unzips, and writes every entry
 * back verbatim (byte-for-byte) unless the target case id differs from the archive's own id, in
 * which case the handful of caseId-bearing files are rewritten to keep the imported case
 * internally consistent (case.json, legacy state/investigation.json, and each captures.jsonl /
 * imports.jsonl record; StateStore normalizes an imported SQLite database on first load).
 * Everything else — screenshots, raw imports, every other state file — copies unchanged either way.
 */
export async function importEncryptedCase(
  store: CaseStore,
  fileBuffer: Buffer,
  password: string,
  options: ImportEncryptedCaseOptions = {},
): Promise<ImportEncryptedCaseResult> {
  // Read the version BEFORE decrypting so it comes from the same bytes the derivation used, then
  // let decryptBuffer be the thing that rejects an unknown/short container. readFormatVersion
  // cannot return undefined past that call — decryptBuffer would already have thrown.
  const formatVersion = readFormatVersion(fileBuffer);
  const zip = await decryptBuffer(fileBuffer, password);
  // Central directory only: sizes, ratio and structure are checked before anything inflates, and
  // every entry then streams to the staging folder instead of into memory (#1828).
  const archiveEntries = listCaseZipEntries(zip);
  const manifestEntries = archiveEntries.filter((entry) => entry.name === ARCHIVE_MANIFEST_PATH);
  if (manifestEntries.length > 1) {
    throw new Error(`not a valid case archive: more than one ${ARCHIVE_MANIFEST_PATH}`);
  }
  const manifestEntry = manifestEntries[0]
    ? { path: ARCHIVE_MANIFEST_PATH, data: readCaseZipEntry(zip, manifestEntries[0]) }
    : undefined;
  const manifestCounts = countsFromManifest(manifestEntry);
  const manifest = parseArchiveManifest(manifestEntry);
  const files = archiveEntries
    .filter((entry) => entry.name !== ARCHIVE_MANIFEST_PATH)
    .map((entry) => ({ path: entry.name, entry }));

  const restored = await restoreCaseZip(store, zip, files, {
    targetCaseId: options.targetCaseId,
    beforePublish: options.beforePublish,
    // Integrity after path safety, and before the case is published. The order is deliberate: an
    // unsafe path is a question about where bytes would land, and it has to be settled before the
    // bytes are worth hashing at all.
    verify: manifest ? (digests) => verifyArchiveManifest(manifest, digests) : undefined,
    // The provenance record, kept with the case instead of dropped on the floor (#904). Written
    // AFTER the entries on purpose: a case that was itself imported carries the PREVIOUS
    // source-manifest.json as an ordinary file, and what belongs on disk afterwards is the manifest
    // of the archive just opened, not the one that travelled inside it. Verbatim bytes, so the file
    // still hashes to what the exporter recorded.
    extraFiles: manifestEntry && manifest ? [{ path: SOURCE_MANIFEST_PATH, data: manifestEntry.data }] : [],
    countEntities: manifestCounts === null,
  });
  return {
    meta: restored.meta,
    counts: manifestCounts ?? restored.counts,
    // Non-null: decryptBuffer above already threw on any container this build cannot read.
    formatVersion: formatVersion!,
    currentFormatVersion: CURRENT_FORMAT_VERSION,
    provenance: manifest ? provenanceOf(manifest) : null,
  };
}
