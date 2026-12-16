/**
 * A gzip file in the drop folder that is not a cloud audit export (those stream, #2336) is
 * decompressed beside itself: `auth.log.gz` → `auth.log`, `logs.tgz` → `logs.tar`, in the same
 * folder, so an `asset=<HOST>/` or KAPE host folder still names the host. The gzip as dropped then
 * moves to `_processed/` like any imported file, and the next sweep imports the decompressed file
 * through every ordinary path — text importers, the EVTX/PCAP tools, the disk streamers.
 *
 * The gzip is read through an O_NOFOLLOW descriptor verified by fstat (storage/noFollowRead.ts) and
 * decompressed into the hunt-zip staging folder (a dot-folder the walker never enters, cleared at the
 * start of every sweep). Only a complete file is published under its final name, by link() — which,
 * like `wx`, never goes through an existing file or link; a name already taken gets `_N`, so nothing
 * the analyst dropped is overwritten. A server stopped mid-decompress therefore never leaves a
 * truncated file for the next sweep to import as evidence: the `.gz` is still there and is simply
 * decompressed again. The decompressed bytes are bounded, so a gzip bomb fills neither the disk nor
 * the sweep's time, and a corrupt or truncated gzip is refused by name.
 */
import { link, realpath, rm, type FileHandle } from "node:fs/promises";
import { basename, dirname, extname, join, sep } from "node:path";
import { Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGunzip } from "node:zlib";
import { openNoFollow } from "../storage/noFollowRead.js";
import { withCaseWrite } from "../storage/caseIncarnation.js";
import { createStagingFile } from "./dropHuntExtract.js";
import type { StreamedDropResult } from "./dropStreamed.js";

/** The most bytes one dropped gzip may decompress to (8 GiB). */
export const DROP_GUNZIP_MAX_BYTES = 8 * 1024 ** 3;

class GunzipTooLargeError extends Error {}

/** The decompressed file's name: `.gz` stripped, `.tgz` → `.tar`, else `.decompressed` appended. */
export function gunzippedName(name: string): string {
  if (/\.tgz$/i.test(name)) return `${name.slice(0, -4)}.tar`;
  const bare = name.replace(/\.gz$/i, "");
  if (bare === name) return `${name}.decompressed`;
  return bare || "decompressed";
}

/**
 * Publishes the complete staged file as `dir/name` by link(), which fails rather than replace an
 * existing name; a name already taken gets `_N` before its extension. `dir` must resolve inside drop/.
 */
async function publishBeside(dropDir: string, staged: string, dir: string, name: string): Promise<string> {
  const [realDrop, realDir] = await Promise.all([realpath(dropDir), realpath(dir)]);
  if (realDir !== realDrop && !realDir.startsWith(realDrop + sep))
    throw new Error("refused to decompress outside the drop folder (security)");
  const ext = extname(name);
  const stem = name.slice(0, name.length - ext.length);
  for (let n = 0; n < 1000; n++) {
    const path = join(dir, n === 0 ? name : `${stem}_${n}${ext}`);
    try {
      await withCaseWrite(dir, () => link(staged, path));
      return path;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
  }
  throw new Error(`no free name to decompress ${name} to`);
}

/** A sink that writes to `out` and fails once more than `maxBytes` have arrived. */
function boundedSink(out: FileHandle, maxBytes: number): Writable {
  let got = 0;
  return new Writable({
    write(chunk: Buffer, _enc, cb) {
      got += chunk.length;
      if (got > maxBytes) return cb(new GunzipTooLargeError());
      out.write(chunk).then(() => cb(), cb);
    },
  });
}

function formatLimit(bytes: number): string {
  const gib = bytes / 1024 ** 3;
  return gib >= 1 ? `${+gib.toFixed(1)} GB` : `${Math.max(1, Math.round(bytes / 1024 ** 2))} MB`;
}

function refusalFor(err: unknown, maxBytes: number): string {
  if (err instanceof GunzipTooLargeError)
    return `decompresses to more than ${formatLimit(maxBytes)} (the drop folder's decompression limit) — refused as a possible gzip bomb; decompress it yourself and drop the result`;
  const code = (err as NodeJS.ErrnoException)?.code ?? "";
  const message = (err as Error)?.message ?? String(err);
  if (code.startsWith("Z_") || /unexpected end of file/i.test(message))
    return `not a valid gzip file (corrupt or truncated: ${message}) — nothing was imported`;
  return `could not be decompressed: ${message}`;
}

/** Decompresses the dropped gzip at `fullPath` beside itself; the next sweep imports the result. */
export async function gunzipBesideDrop(
  dropDir: string,
  fullPath: string,
  maxBytes: number = DROP_GUNZIP_MAX_BYTES,
): Promise<StreamedDropResult> {
  const source = await openNoFollow(fullPath);
  let staged: { path: string; handle: FileHandle } | undefined;
  try {
    staged = await createStagingFile(dropDir);
    const read = source.createReadStream({ start: 0, autoClose: false });
    await pipeline(read, createGunzip(), boundedSink(staged.handle, maxBytes));
    await staged.handle.close();
    const published = await publishBeside(
      dropDir,
      staged.path,
      dirname(fullPath),
      gunzippedName(basename(fullPath)),
    );
    return {
      ok: true,
      submitted: `decompressed to ${basename(published)}; that file imports on the next sweep`,
    };
  } catch (err) {
    return { ok: false, reason: refusalFor(err, maxBytes) };
  } finally {
    await source.close().catch(() => undefined);
    if (staged) {
      await staged.handle.close().catch(() => undefined);
      await rm(staged.path, { force: true }); // the published link keeps the file
    }
  }
}
