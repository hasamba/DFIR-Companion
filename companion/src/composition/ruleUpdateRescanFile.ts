import { readFile, stat } from "node:fs/promises";
import { basename, extname, join, posix } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { EXPORT_STAGING_DIRNAME } from "../storage/exportStaging.js";
import { hashFile } from "../analysis/custody.js";
import { DROP_PROCESSED } from "../analysis/dropScan.js";
import type { ToolConfig } from "../integrations/tools/toolConfig.js";
import type { ToolRunner } from "../integrations/tools/toolRunner.js";
import type { ToolRunCache } from "../integrations/tools/toolProvenance.js";
import { describeToolRun } from "../integrations/tools/toolProvenance.js";
import {
  resolveContainedPath,
  runToolAgainstFile,
  ToolNoOutputError,
} from "../integrations/tools/runToolImport.js";
import { mapStagedPath } from "../integrations/tools/toolInput.js";
import { outputDelta } from "../integrations/tools/toolOutputDelta.js";
import type { ToolRunEntry } from "../integrations/tools/toolRunLedger.js";

/**
 * One file of a rule-update re-scan (#3175): find the evidence again, run the tool with its current
 * rules, and work out which matches are new against everything the tool reported for these bytes
 * before. Importing the delta and tagging it is the job's business (ruleUpdateRescan.ts).
 */

/** How many `<stem>_<n><ext>` names the drop folder's uniqueDest may have given a moved file. */
const MAX_DROP_SIBLINGS = 20;

/** Every place the scanned file may be kept now: where it was, then where a drop sweep moved it. */
function candidates(entry: ToolRunEntry): string[] {
  const out = [entry.input];
  if (entry.dropRelpath) {
    const moved = posix.join("drop", DROP_PROCESSED, entry.dropRelpath.split("\\").join("/"));
    const ext = extname(moved);
    const stem = moved.slice(0, moved.length - ext.length);
    out.push(moved);
    for (let n = 1; n <= MAX_DROP_SIBLINGS; n++) out.push(`${stem}_${n}${ext}`);
  }
  return out;
}

/**
 * The file this entry scanned, found by its recorded size and SHA-256 — never by name alone: two
 * hosts' Security.evtx dropped one after the other land as Security.evtx and Security_1.evtx.
 * Null when no candidate inside the case holds those bytes any more.
 */
export async function locateScannedFile(
  store: CaseStore,
  caseId: string,
  entry: ToolRunEntry,
): Promise<string | null> {
  const caseDir = store.caseDir(caseId);
  for (const rel of candidates(entry)) {
    let abs: string;
    try {
      abs = resolveContainedPath(caseDir, rel);
      const st = await stat(abs);
      if (!st.isFile() || st.size !== entry.bytes) continue;
      if ((await hashFile(abs)) === entry.sha256) return abs;
    } catch {
      /* not here — try the next place */
    }
  }
  return null;
}

/**
 * Every earlier output for the file, with the path the tool was handed then rewritten to the path it
 * is handed now (YARA prints it on every match). Null when any of them cannot be read: comparing
 * against part of the baseline would report old matches as new.
 */
export async function readBaseline(
  store: CaseStore,
  caseId: string,
  entry: ToolRunEntry,
  target: string,
  maxBytes: number,
): Promise<string[] | null> {
  const texts: string[] = [];
  for (const name of entry.outputs) {
    const path = join(store.importsDir(caseId), basename(name));
    try {
      if ((await stat(path)).size > maxBytes) return null;
      texts.push(mapStagedPath(await readFile(path, "utf8"), entry.scannedPath, target));
    } catch {
      return null;
    }
  }
  return texts;
}

export interface RescanFileDeps {
  store: CaseStore;
  cfg: ToolConfig;
  runner: ToolRunner;
  teamMode: boolean;
  cache: ToolRunCache;
}

export interface RescanFileDelta {
  /** The new records in the tool's own format; "" when nothing is new. */
  text: string;
  newRecords: number;
  totalRecords: number;
  /** The custody source line for the stored delta. */
  source: string;
}

/** Run the tool on `target` and diff its output against `baseline`. Null: outputs not comparable. */
export async function rescanFileDelta(
  deps: RescanFileDeps,
  caseId: string,
  entry: ToolRunEntry,
  target: string,
  baseline: readonly string[],
): Promise<RescanFileDelta | null> {
  const { store, cfg } = deps;
  const run = await runToolAgainstFile({
    cfg,
    runner: deps.runner,
    targetPath: target,
    workDir: join(store.casesRoot, EXPORT_STAGING_DIRNAME),
    scope: { casesRoot: store.casesRoot, caseDir: store.caseDir(caseId) },
    teamMode: deps.teamMode,
    cache: deps.cache,
    stageName: basename(entry.originalName),
  }).catch((err: unknown) => {
    if (err instanceof ToolNoOutputError && err.cleanScan) return null; // still clean: nothing new
    throw err;
  });
  if (!run) return { text: "", newRecords: 0, totalRecords: 0, source: "" };
  const delta = outputDelta(cfg.importKind, baseline, run.outputText);
  if (!delta) return null;
  return {
    ...delta,
    source:
      `${describeToolRun(run.provenance)} | rule-update re-scan delta: ${delta.newRecords} new of ` +
      `${delta.totalRecords} record(s); the output sha256 above is the tool's full output, not this delta`,
  };
}
