/**
 * Read the small samples a drop review classifies a file by (#4334): the start, and for a large plain file a
 * window from its middle and its end. Every read is from one descriptor that refuses links, in a folder that is
 * really inside drop/ (#4348). A gzip gives a bounded start only; no other archive is opened.
 */
import { join } from "node:path";
import { gunzipBufferHead, isGzipMagic } from "../analysis/cloudStreamReader.js";
import { looksBinary } from "../analysis/dropScan.js";
import { classifySample, sampleTimes, typeFromName } from "../analysis/dropReviewClassify.js";
import { sampleHead, sampleLater } from "../analysis/dropReviewSample.js";
import { posixRel, type FileVersion, type ReviewFile } from "../analysis/dropReviewStore.js";
import { decodeImportedText } from "../ingest/decodeText.js";
import { openNoFollow, withReadRoot } from "../storage/noFollowRead.js";

export const REVIEW_WINDOW_BYTES = 64 * 1024;
const GZIP_HEAD_BYTES = 256 * 1024;

/** The windows of a file: its start, then its middle and end when it is large and not compressed. */
async function readWindows(path: string, size: number): Promise<{ buffers: Buffer[]; cut: boolean }> {
  const handle = await openNoFollow(path);
  const read = async (at: number): Promise<Buffer> => {
    const buf = Buffer.alloc(Math.min(REVIEW_WINDOW_BYTES, Math.max(0, size - at)));
    const { bytesRead } = await handle.read(buf, 0, buf.length, at);
    return buf.subarray(0, bytesRead);
  };
  try {
    const head = await read(0);
    if (isGzipMagic(head)) return { buffers: [await gunzipBufferHead(head, GZIP_HEAD_BYTES)], cut: true };
    if (size < 3 * REVIEW_WINDOW_BYTES) return { buffers: [head], cut: size > head.length };
    const later = [Math.floor(size / 2), size - REVIEW_WINDOW_BYTES];
    return { buffers: [head, await read(later[0]), await read(later[1])], cut: true };
  } finally {
    await handle.close();
  }
}

/** One file's type and times. A file that cannot be read is Mixed or unknown: the import names what is wrong. */
export async function sampleDropFile(
  dropDir: string,
  file: FileVersion,
  detectKind: (filename: string, text: string) => string,
): Promise<ReviewFile> {
  const base = { relpath: posixRel(file.relpath), size: file.size, mtimeMs: file.mtimeMs };
  const named = typeFromName(file.relpath);
  if (named) return { ...base, type: named, from: "", to: "" };
  try {
    const { buffers, cut } = await withReadRoot(dropDir, () =>
      readWindows(join(dropDir, file.relpath), file.size),
    );
    const wide = buffers[0][0] === 0xff || buffers[0][0] === 0xfe; // UTF-16 text: a NUL is no sign there
    if (!wide && looksBinary(buffers[0])) return { ...base, type: "mixed", from: "", to: "" };
    const head = sampleHead(decodeImportedText(buffers[0]), cut);
    const later = (wide ? [] : buffers.slice(1)).map((b) => sampleLater(b.toString("utf8"), head));
    const type = classifySample({ relpath: file.relpath, head, later, detectKind });
    const times = sampleTimes([head, ...later]);
    // The end is known only when it was read: a compressed file's sample stops near its start.
    return { ...base, type, from: times.from, to: cut && !later.length ? "" : times.to };
  } catch {
    return { ...base, type: "mixed", from: "", to: "" };
  }
}
