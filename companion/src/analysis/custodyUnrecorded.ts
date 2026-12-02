import { readdir, stat } from "node:fs/promises";
import { join, resolve } from "node:path";
import type { CustodyMismatch, CustodyRecord, Rehash } from "./custody.js";
import { isTransientCasePath } from "./caseTransientPaths.js";

// Evidence files with no custody record (#3182). The bytes are written to their final name BEFORE
// the custody entry is appended, so an append that fails (or a crash between the two) leaves a
// stored file nothing in the chain describes. The user's decision: never delete stored bytes; list
// the file in Verify, the integrity sweep and the report release gate instead.

/** The case folders the companion stores evidence in — the four CaseStore save methods. */
export const EVIDENCE_DIRS = ["imports", "screenshots"] as const;

/**
 * A file modified this recently may still be mid-write or about to be announced (a large copy keeps
 * moving its mtime until it finishes), so it is not judged yet.
 */
export const UNRECORDED_GRACE_MS = 2 * 60 * 1000;

/**
 * The comparison key for a path. Windows file names ignore letter case, and a recorded path can be
 * spelled differently from the stored name (a hand-typed path the server-path guard accepted, or a
 * pre-#349 absolute record from a differently typed cases root), so on win32 both sides are
 * lowercased, the same rule the guard's inside() uses (#3270). Read at call time, not cached.
 */
function pathKey(p: string): string {
  const resolved = resolve(p);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

/** The reserved sequence number a stored name starts with (`0007_alerts.csv`, `000123_<ts>_…webp`). */
function sequenceOf(name: string): number | null {
  const match = /^(\d+)_/.exec(name);
  return match ? Number(match[1]) : null;
}

/**
 * Earliest valid collectedAt in the log — when custody started for this case. A loop, not
 * Math.min(...): a long case holds more records than a call can take arguments. No usable time
 * leaves it at +Infinity: nothing tells a pre-custody file from a later one, so the time rule exempts.
 */
function custodyStartMs(records: readonly CustodyRecord[]): number {
  let start = Number.POSITIVE_INFINITY;
  for (const r of records) {
    const t = Date.parse(r.collectedAt);
    if (t < start) start = t;
  }
  return start;
}

/** What the judge needs about the case beyond the file itself. */
interface Context {
  startMs: number;
  now: number;
  /** SHA-256 of every `received` entry, and their sizes (null when one has no size). */
  receiptHashes: ReadonlySet<string>;
  receiptSizes: ReadonlySet<number> | null;
  rehash: (artifactPath: string) => Promise<Rehash>;
}

function receiptsOf(records: readonly CustodyRecord[]): Pick<Context, "receiptHashes" | "receiptSizes"> {
  const receipts = records.filter((r) => r.event === "received");
  const sizes = receipts.map((r) => r.bytes);
  return {
    receiptHashes: new Set(receipts.map((r) => r.sha256)),
    receiptSizes: sizes.every((b) => typeof b === "number") ? new Set(sizes) : null,
  };
}

async function regularFiles(dir: string, subdir: string): Promise<string[]> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    return entries
      .filter((e) => e.isFile() && !isTransientCasePath(`${subdir}/${e.name}`))
      .map((e) => e.name);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
}

/**
 * Pre-custody files are exempt (#3182, user decision). A case with no custody log at all is never
 * flagged. Otherwise a file is pre-custody when its sequence number is below the lowest recorded
 * file in the same folder — a stored fact that survives export, re-import and restore, unlike
 * mtime. Only when nothing in the folder is recorded (or the name has no number) does it fall back
 * to comparing the file's mtime with the first custody record. Neither exemption holds for a file
 * whose bytes match a `received` entry: that file arrived after custody began, so it is listed —
 * the case where a case's first import failed its append and the retry was recorded (#3182).
 */
export async function findUnrecordedEvidence(
  // `isVirtualPath` is custody's isReceivedPath, passed in so this module never imports custody.ts
  // at runtime (custody.ts calls this one).
  input: {
    caseDir: string;
    records: readonly CustodyRecord[];
    isVirtualPath: (artifactPath: string) => boolean;
    now?: number;
  },
  rehash: (artifactPath: string) => Promise<Rehash>,
): Promise<CustodyMismatch[]> {
  if (input.records.length === 0) return [];
  const ctx: Context = {
    startMs: custodyStartMs(input.records),
    now: input.now ?? Date.now(),
    ...receiptsOf(input.records),
    rehash,
  };
  const recorded = new Set(
    input.records.filter((r) => !input.isVirtualPath(r.artifactPath)).map((r) => pathKey(r.artifactPath)),
  );
  const found: CustodyMismatch[] = [];
  for (const subdir of EVIDENCE_DIRS) {
    const dir = join(input.caseDir, subdir);
    const names = await regularFiles(dir, subdir);
    const recordedSeqs = names
      .filter((n) => recorded.has(pathKey(join(dir, n))))
      .map(sequenceOf)
      .filter((s): s is number => s !== null);
    const firstRecordedSeq = recordedSeqs.reduce<number | null>(
      (min, s) => (min === null || s < min ? s : min),
      null,
    );
    for (const name of names) {
      const artifactPath = join(dir, name);
      if (recorded.has(pathKey(artifactPath))) continue;
      const mismatch = await judge(artifactPath, sequenceOf(name), firstRecordedSeq, ctx);
      if (mismatch) found.push(mismatch);
    }
  }
  return found;
}

async function judge(
  artifactPath: string,
  seq: number | null,
  firstRecordedSeq: number | null,
  ctx: Context,
): Promise<CustodyMismatch | null> {
  const base = { artifactPath, recordedSha256: "", reason: "unrecorded" as const };
  let st: Awaited<ReturnType<typeof stat>>;
  try {
    st = await stat(artifactPath);
  } catch (err) {
    // Gone since the listing: nothing to report. Any other error (permissions, I/O) means the check
    // is incomplete, so the file is listed with the error code rather than silently skipped.
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    return { ...base, actualSha256: null, detail: code ?? (err as Error).message };
  }
  if (ctx.now - st.mtimeMs < UNRECORDED_GRACE_MS) return null;
  const exempt =
    seq !== null && firstRecordedSeq !== null ? seq < firstRecordedSeq : st.mtimeMs < ctx.startMs;
  // Only an exempt file whose size matches a receipt is hashed to test the override: cheap for an
  // old case full of pre-custody files.
  if (exempt && ctx.receiptSizes !== null && !ctx.receiptSizes.has(st.size)) return null;
  const hashed = await ctx.rehash(artifactPath);
  if ("missing" in hashed) return null;
  if (exempt && !("sha256" in hashed && ctx.receiptHashes.has(hashed.sha256))) return null;
  if ("sha256" in hashed) return { ...base, actualSha256: hashed.sha256 };
  return { ...base, actualSha256: null, detail: "refused" in hashed ? hashed.refused : hashed.unreadable };
}
