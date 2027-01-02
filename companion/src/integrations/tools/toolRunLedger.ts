import { readFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import type { CaseStore } from "../../storage/caseStore.js";
import { StateLock } from "../../analysis/stateLock.js";
import { replaceStateFile } from "../../storage/lenientRows.js";

/**
 * Which case files each local tool has scanned, and what it reported for them (#3175) — the record a
 * rule-update re-scan works from. Side file `state/tool-runs.json`, NOT InvestigationState. One entry
 * per (tool, file contents): the same bytes dropped twice are one piece of evidence to re-scan.
 *
 * An imported case archive restores state/ verbatim, so every entry is validated on READ: a path that
 * is absolute or climbs out, an output name with a separator, a malformed field — the entry is dropped.
 * Callers still contain every path against the case folder before opening it.
 */

export interface ToolRunEntry {
  toolId: string;
  /** Where the scanned file is kept, relative to the case folder (forward slashes). */
  input: string;
  /** The file's original name — a folder-root tool reads the log channel from it. */
  originalName: string;
  /** The exact path the tool was handed, as it appears in the tool's own output text. */
  scannedPath: string;
  sha256: string;
  bytes: number;
  /** The drop-folder path it came from: the file moves to drop/_processed/ after the run. */
  dropRelpath?: string;
  /** The analyst-declared host for the tool's output (#1496). */
  assetHost?: string;
  /** Stored names (under imports/) of every output this tool produced for the file, oldest first. */
  outputs: string[];
  firstRunAt: string;
  lastRunAt: string;
}

export type ToolRunRecord = Omit<ToolRunEntry, "outputs" | "firstRunAt" | "lastRunAt"> & { output?: string };

/** Entries kept per case; the oldest-scanned are dropped first. */
export const MAX_TOOL_RUN_ENTRIES = 500;
/** Earlier outputs kept per entry — a re-scan reads every one of them as its baseline. */
export const MAX_ENTRY_OUTPUTS = 20;

const SHA256 = /^[0-9a-f]{64}$/;
const STORED_NAME = /^[\w.\-]{1,200}$/;

function safeRelative(p: unknown): p is string {
  if (typeof p !== "string" || !p || p.includes("\0") || isAbsolute(p) || /^[a-zA-Z]:/.test(p)) return false;
  return !p.split(/[\\/]/).some((seg) => seg === "..");
}

const str = (v: unknown, max = 4096): v is string => typeof v === "string" && v.length > 0 && v.length <= max;

export function validEntry(v: unknown): ToolRunEntry | null {
  if (!v || typeof v !== "object") return null;
  const e = v as Record<string, unknown>;
  if (!str(e.toolId, 100) || !safeRelative(e.input) || !str(e.originalName, 300) || !str(e.scannedPath))
    return null;
  if (typeof e.sha256 !== "string" || !SHA256.test(e.sha256)) return null;
  if (typeof e.bytes !== "number" || !Number.isSafeInteger(e.bytes) || e.bytes < 0) return null;
  if (e.dropRelpath !== undefined && !safeRelative(e.dropRelpath)) return null;
  if (e.assetHost !== undefined && !str(e.assetHost, 300)) return null;
  if (!Array.isArray(e.outputs) || !e.outputs.every((o) => typeof o === "string" && STORED_NAME.test(o)))
    return null;
  if (!str(e.firstRunAt, 64) || !str(e.lastRunAt, 64)) return null;
  return {
    toolId: e.toolId,
    input: e.input,
    originalName: e.originalName,
    scannedPath: e.scannedPath,
    sha256: e.sha256,
    bytes: e.bytes,
    ...(e.dropRelpath !== undefined ? { dropRelpath: e.dropRelpath } : {}),
    ...(e.assetHost !== undefined ? { assetHost: e.assetHost } : {}),
    outputs: (e.outputs as string[]).slice(-MAX_ENTRY_OUTPUTS),
    firstRunAt: e.firstRunAt,
    lastRunAt: e.lastRunAt,
  };
}

function upserted(entries: readonly ToolRunEntry[], rec: ToolRunRecord, at: string): ToolRunEntry[] {
  const { output, ...fields } = rec;
  const idx = entries.findIndex((e) => e.toolId === rec.toolId && e.sha256 === rec.sha256);
  const prior = idx >= 0 ? entries[idx] : undefined;
  const outputs = [
    ...(prior?.outputs ?? []),
    ...(output && !prior?.outputs.includes(output) ? [output] : []),
  ];
  const entry: ToolRunEntry = {
    ...fields,
    outputs: outputs.slice(-MAX_ENTRY_OUTPUTS),
    firstRunAt: prior?.firstRunAt ?? at,
    lastRunAt: at,
  };
  const rest = entries.filter((_, i) => i !== idx);
  return [...rest, entry].slice(-MAX_TOOL_RUN_ENTRIES);
}

const ledgerLock = new StateLock();

/** Write the ledger; a file with an entry that cannot be read is kept as a copy first. */
const replaceStateLedger = (path: string, content: string): Promise<void> =>
  replaceStateFile(path, content, (v) => Array.isArray(v) && v.every((e) => !!validEntry(e)));

export class ToolRunLedger {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "tool-runs.json");
  }

  async list(caseId: string, toolId?: string): Promise<ToolRunEntry[]> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readFile(this.path(caseId), "utf8"));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT" || err instanceof SyntaxError) return [];
      throw err;
    }
    const entries = Array.isArray(parsed) ? parsed.map(validEntry).filter((e): e is ToolRunEntry => !!e) : [];
    return toolId ? entries.filter((e) => e.toolId === toolId) : entries;
  }

  /** Record a scan of a file (with the output it produced, if any). Re-scanning the same bytes updates it. */
  record(caseId: string, rec: ToolRunRecord): Promise<void> {
    return ledgerLock.runExclusive(caseId, async () => {
      const current = await this.list(caseId);
      const next = upserted(current, rec, new Date().toISOString());
      await this.cases.mkdirInCase(this.cases.stateDir(caseId));
      await replaceStateLedger(this.path(caseId), JSON.stringify(next, null, 2));
    });
  }

  /** Add a re-scan's delta output to an existing entry, so the next re-scan diffs against it too. */
  appendOutput(caseId: string, entry: ToolRunEntry, output: string): Promise<void> {
    const { outputs: _o, firstRunAt: _f, lastRunAt: _l, ...fields } = entry;
    return this.record(caseId, { ...fields, output });
  }
}
