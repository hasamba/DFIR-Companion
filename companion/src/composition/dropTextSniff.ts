/**
 * Which uncompressed drop-folder files may join a TEXT batch (#3676) — a run of small files of one
 * kind merged into the case with one whole-case load and one save (composition/importIngestTextBatch.ts).
 *
 * A file batches only when the one-at-a-time path (composition/dropFolder.ts `processDropFile`) would
 * reach its whole-text read and hand the text to the same importer: so every routing step that comes
 * before that read in processDropFile is mirrored here, in the same order — gzip (the stream batch),
 * a hunt-export zip, a macOS login-item plist, a raw tool input (built in, or an extension a custom
 * tool claims), over the drop read ceiling, an image, and the in-parts read of a large SIEM / Windows
 * log. The kind is resolved on the 8 KB head here; the batch resolves it again on the whole text
 * and hands the file back when the two differ. Advisory only, like the stream batch's sniff.
 */
import { basename, extname } from "node:path";
import { classifyDropFile, isOversize } from "../analysis/dropScan.js";
import { assetHostFromDropRelpath } from "../analysis/assetHost.js";
import { isGzipMagic } from "../analysis/cloudStreamReader.js";
import { detectBinaryImportKind } from "../analysis/macBinaryDetect.js";
import { readHeadNoFollow } from "../storage/noFollowRead.js";
import { decodeImportedText } from "../ingest/decodeText.js";
import { isZipCandidate } from "./dropHuntZip.js";
import { WINLOG_MIN } from "./dropStreamed.js";
import { DROP_BATCH_FILE_MAX_BYTES, DROP_TEXT_BATCH_KINDS, type DropSniff } from "./dropBatchPlan.js";
import type { DropFileStat } from "../analysis/dropScan.js";

/** The bytes of a file's head the sniff reads — the same 8 KB processDropFile classifies on. */
export const DROP_TEXT_SNIFF_BYTES = 8192;

/** What the sweep knows about the drop folder's routing that the sniff needs. */
export interface DropTextSniffDeps {
  /** The drop folder's whole-read ceiling (DFIR_DROP_MAX_BYTES). */
  maxBytes: number;
  /** An extension a configured external tool claims. */
  rawExtClaimed: (ext: string) => boolean;
  /** A kind a user-authored declarative importer takes (it runs instead of the built-in). */
  customKind?: (kind: string) => boolean;
}

/** Whether processDropFile would read `file` whole as text — from its name, size and head. */
export function readsAsWholeText(file: DropFileStat, head: Buffer, deps: DropTextSniffDeps): boolean {
  if (!head.length || isGzipMagic(head)) return false;
  if (isZipCandidate(file.relpath, head)) return false;
  if (detectBinaryImportKind(basename(file.relpath), head)) return false;
  const ext = extname(file.relpath).toLowerCase();
  if (classifyDropFile(file.relpath, head) === "raw-tool-input" || deps.rawExtClaimed(ext)) return false;
  if (isOversize(file.size, deps.maxBytes)) return false;
  if (classifyDropFile(file.relpath) === "image") return false;
  return file.size < WINLOG_MIN && file.size <= DROP_BATCH_FILE_MAX_BYTES;
}

/** A text file's batch sniff, or undefined when it may not join a text batch. */
export async function sniffDropTextFile(
  fullPath: string,
  file: DropFileStat,
  resolveImportKind: (filename: string, text: string) => string,
  deps: DropTextSniffDeps,
): Promise<DropSniff | undefined> {
  if (file.size <= 0 || file.size > DROP_BATCH_FILE_MAX_BYTES) return undefined;
  let head: Buffer;
  try {
    head = await readHeadNoFollow(fullPath, Math.min(DROP_TEXT_SNIFF_BYTES, file.size));
  } catch {
    return undefined; // the one-at-a-time path reads it and names whatever is wrong
  }
  if (!readsAsWholeText(file, head, deps)) return undefined;
  const name = basename(file.relpath);
  const kind = resolveImportKind(name, decodeImportedText(head));
  if (!DROP_TEXT_BATCH_KINDS.has(kind) || deps.customKind?.(kind)) return undefined;
  return { kind, gzip: false, mode: "text", assetHost: assetHostFromDropRelpath(file.relpath) || "" };
}
