import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import type { Request } from "express";
import { resolveTrailerProfile } from "../analysis/webRecordFields.js";
import type { Severity } from "../analysis/stateTypes.js";
import type { RegisteredJob } from "../analysis/jobManager.js";
import { hasParseProgress } from "./importKinds.js";
import type { createImportJobTracking } from "./importJobTracking.js";
import type { ImportBase } from "./context.js";
import { kapeFolderFields } from "../analysis/kapeHost.js";
import { createSuperEvictionTally, type SuperEviction } from "../analysis/superTimelineStore.js";

/**
 * What the import's record says the super-timeline cap dropped (#2816): the settle's own report plus
 * what a batched Velociraptor run reported while it ran — rows the settle can no longer see.
 */
export function evictedInImport(
  base: Pick<ImportBase, "superEvictions">,
  settled: SuperEviction | undefined,
): SuperEviction | undefined {
  return base.superEvictions ? base.superEvictions.plus(settled) : settled;
}

/**
 * The ImportBase object both `/cases/:id/import` and `/cases/:id/import-file` build identically —
 * extracted so neither grows the size-ledgered `routes/import.ts` (#993 added the trailerProfile
 * piece with no headroom left to spend; see `companion/scripts/check-file-size.mjs`). Takes the
 * whole `req` (not just `req.body?.webLogFormat`) so the call site fits this file's line-width gate.
 */
/**
 * The resumable job's parameters for the two generic routes — what importRecovery.ts restores an
 * interrupted import from, so everything that shaped the import must be here: the analyst's declared
 * host included (#1496), or a resumed import would land its rows under the record names.
 */
export function importJobParameters(o: {
  kind: string;
  storedName: string;
  seq: number;
  importedAt: string;
  minSeverity: Severity | undefined;
  streaming: boolean;
  req: Request;
  input?: { openedPath?: string }; // /import-file's opened path (#3610)
}): Record<string, string | number | boolean | null> {
  const assetHost =
    typeof o.req.body?.assetHost === "string" && o.req.body.assetHost ? o.req.body.assetHost : null;
  return {
    kind: o.kind,
    storedName: o.storedName,
    sequence: o.seq,
    importedAt: o.importedAt,
    minSeverity: o.minSeverity ?? null,
    streaming: o.streaming,
    assetHost,
    // An /import-file KAPE CSV's folder candidate (#3610): re-matched to the case's hosts on resume.
    kapeFolderHost: kapeFolderFields(o.kind, o.input?.openedPath).kapeFolderHost ?? null,
  };
}

export function buildImportBase(o: {
  storedName: string;
  seq: number;
  importedAt: string;
  kind: string;
  minSeverity: Severity | undefined;
  tracking: ReturnType<typeof createImportJobTracking>;
  job: RegisteredJob | undefined;
  req: Request;
  /** The attempt's recorder when the route made one first, to record detection (#1736). */
  debug?: ImportDebugRecorder;
  /** The server-side path /import-file opened (#3610); inline and uploaded bodies have none. */
  openedPath?: string;
}): ImportBase {
  const trailerProfile =
    o.kind === "combinedlog" ? resolveTrailerProfile(o.req.body?.webLogFormat) : undefined;
  return {
    label: o.storedName,
    idPrefix: `${o.seq}`,
    debug: o.debug ?? createImportDebugRecorder(), // one per attempt (#1736)
    superEvictions: createSuperEvictionTally(), // one per attempt (#2816)
    importedAt: o.importedAt,
    onProgress: o.tracking.onProgress,
    ...(hasParseProgress(o.kind) ? { onParseProgress: o.tracking.onParseProgress } : {}),
    minSeverity: o.minSeverity,
    ...(o.job?.signal ? { signal: o.job.signal } : {}),
    ...(trailerProfile ? { combinedLog: { trailerProfile } } : {}),
    // Validated and normalised by registerImportAssetHostGuard before the route ran (#1496).
    ...(typeof o.req.body?.assetHost === "string" && o.req.body.assetHost
      ? { assetHost: o.req.body.assetHost }
      : {}),
    ...kapeFolderFields(o.kind, o.openedPath), // the opened path's KAPE folder (#3610)
  };
}
