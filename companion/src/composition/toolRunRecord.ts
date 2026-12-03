import { createHash } from "node:crypto";
import { stat } from "node:fs/promises";
import { basename, relative, sep } from "node:path";
import type { Buffer } from "node:buffer";
import type { CaseStore } from "../storage/caseStore.js";
import { hashFile } from "../analysis/custody.js";
import { ToolRunLedger } from "../integrations/tools/toolRunLedger.js";
import { rescanSupported } from "../integrations/tools/toolOutputDelta.js";
import { getServerLogger } from "../logging/serverLogger.js";

/**
 * Write one local tool run into the case's tool-run ledger (#3175), so a later rules update can offer
 * to re-scan the file. Best effort: a ledger that cannot be written never fails the analyst's run —
 * the only cost is that this file is not offered for a re-scan. Only the tools a re-scan supports
 * are recorded (and hashed): there is no reason to hash a multi-GB PCAP nothing will re-scan.
 */
export interface ToolRunFacts {
  toolId: string;
  /** The contained absolute path the tool was handed. */
  scannedPath: string;
  /** Where the evidence is kept when that differs from scannedPath (a preserved upload). */
  keptPath?: string;
  /** The bytes, when the caller holds them (an upload) — saves re-reading the file to hash it. */
  bytes?: Buffer;
  originalName?: string;
  dropRelpath?: string;
  assetHost?: string;
  /** The stored name of the output it produced; absent for a clean scan. */
  output?: string;
}

export async function recordToolRun(store: CaseStore, caseId: string, facts: ToolRunFacts): Promise<void> {
  if (!rescanSupported(facts.toolId)) return;
  try {
    const kept = facts.keptPath ?? facts.scannedPath;
    const input = relative(store.caseDir(caseId), kept).split(sep).join("/");
    const sha256 = facts.bytes
      ? createHash("sha256").update(facts.bytes).digest("hex")
      : await hashFile(kept);
    const size = facts.bytes ? facts.bytes.byteLength : (await stat(kept)).size;
    await new ToolRunLedger(store).record(caseId, {
      toolId: facts.toolId,
      input,
      originalName: facts.originalName ?? basename(facts.scannedPath),
      scannedPath: facts.scannedPath,
      sha256,
      bytes: size,
      ...(facts.dropRelpath ? { dropRelpath: facts.dropRelpath } : {}),
      ...(facts.assetHost ? { assetHost: facts.assetHost } : {}),
      ...(facts.output ? { output: facts.output } : {}),
    });
  } catch (err) {
    getServerLogger().warn(
      `[tools] ${caseId}: could not record the ${facts.toolId} run for a later re-scan — ${(err as Error).message}`,
      { caseId },
    );
  }
}
