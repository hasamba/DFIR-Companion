/**
 * #3731: a bounded HEAD that reads as an Azure configuration snapshot is never enough to skip a file.
 * The head reader completes a cut JSON array to its whole elements, or hands back one whole JSON Lines
 * record, so a file larger than the head is judged again on its whole text before /import-file or
 * /import-upload refuses it. A file the head already covered was judged whole.
 */
import type { FileHandle } from "node:fs/promises";
import { azureConfigSnapshotLabel } from "../analysis/azureConfigSnapshot.js";
import { IMPORT_FILE_HEAD_BYTES, readImportFileBounded } from "./importFileHead.js";

export interface SnapshotConfirmed {
  kind: string;
  /** The text the kind and any refusal sentence come from: the whole file once it was read. */
  sample: string;
}

export async function confirmSnapshotOnWholeFile(
  handle: FileHandle,
  kind: string,
  sample: string,
  gzip: boolean,
  resolve: (text: string) => string,
): Promise<SnapshotConfirmed> {
  if (kind !== "unknown" || gzip || !azureConfigSnapshotLabel(sample)) return { kind, sample };
  if ((await handle.stat()).size <= IMPORT_FILE_HEAD_BYTES) return { kind, sample };
  const read = await readImportFileBounded(handle, kind);
  // Over the cap or changed while read: the head's answer stands; the whole read later says the rest.
  if (read.text === undefined) return { kind, sample };
  return { kind: resolve(read.text), sample: read.text };
}
