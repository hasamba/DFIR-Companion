/**
 * Evidence-first persist of an import's text (lifted out of composition/importIngest.ts for #3676):
 * the next sequence number, the stored copy (custody record and hash come with saveImport), and the
 * `imports.jsonl` audit line. The drop folder's text batch stores each of its files through the same
 * function as a file imported on its own, so a batched file's stored copy, hash and audit line are
 * the ones it would have had.
 */
import { Buffer } from "node:buffer";
import type { ArtifactProvenance, CaseStore } from "../storage/caseStore.js";

export interface PersistedText {
  storedName: string;
  importedAt: string;
  seq: number;
}

export async function persistTextEvidence(
  store: CaseStore,
  caseId: string,
  originalName: string,
  text: string,
  provenance?: ArtifactProvenance,
  /** Called with the stored name before anything is written (the drop batch's crash marker). */
  beforeWrite?: (storedName: string) => Promise<void>,
): Promise<PersistedText> {
  const seq = await store.nextImportSeq(caseId);
  const safe = originalName.replace(/[^\w.\-]+/g, "_").slice(0, 80) || "import.dat";
  const storedName = `${String(seq).padStart(4, "0")}_${safe}`;
  await beforeWrite?.(storedName);
  const importedAt = new Date().toISOString();
  await store.saveImport(caseId, storedName, text, provenance);
  await store.appendImport(caseId, {
    caseId,
    sequenceNumber: seq,
    importedAt,
    filename: storedName,
    originalName,
    rows: 0,
    bytes: Buffer.byteLength(text, "utf8"),
  });
  return { storedName, importedAt, seq };
}

/**
 * The bytes-in twin of persistTextEvidence: the same sequence allocation, audit line and custody
 * record, writing a Buffer verbatim instead of a UTF-8 string, which is what "preserve the original
 * byte-for-byte" (#688) requires of a .evtx or a PCAP.
 */
export async function persistBytesEvidence(
  store: CaseStore,
  caseId: string,
  originalName: string,
  bytes: Buffer,
  provenance?: ArtifactProvenance,
  rows = 0,
): Promise<PersistedText> {
  const seq = await store.nextImportSeq(caseId);
  const safe = originalName.replace(/[^\w.\-]+/g, "_").slice(0, 80) || "evidence.bin";
  const storedName = `${String(seq).padStart(4, "0")}_${safe}`;
  const importedAt = new Date().toISOString();
  await store.saveRawImport(caseId, storedName, bytes, provenance);
  await store.appendImport(caseId, {
    caseId,
    sequenceNumber: seq,
    importedAt,
    filename: storedName,
    originalName,
    rows,
    bytes: bytes.byteLength,
  });
  return { storedName, importedAt, seq };
}
