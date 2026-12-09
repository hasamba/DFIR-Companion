import type { Request, Response } from "express";
import { open, type FileHandle } from "node:fs/promises";
import { join } from "node:path";
import { dropReadLimitsFromEnv } from "../analysis/dropScan.js";
import {
  prepareOfflineCollection,
  runOfflineCollection,
  type OfflineCollectionDeps,
  type PrepareInput,
} from "./offlineCollectionImport.js";
import type { OfflineCollectionsPort, RouteContext } from "../routes/context.js";
import type { ImportFromHandleInput } from "../routes/importFromHandle.js";
import { EXPORT_STAGING_DIRNAME } from "../storage/exportStaging.js";
import { unlockParkedCollection } from "./dropOfflineCollection.js";
import { tryQueueHuntExport } from "./huntZipUpload.js";

/**
 * A Velociraptor offline collection zip sent to the dashboard's upload (#3336) — checked in
 * routes/importFromHandle.ts before the text sniff, which cannot read a zip. Everything the analyst
 * may have to answer is settled BEFORE the 202, while the request is still open:
 *
 * - an encrypted collection no build password opens answers 422 `needsPassword`; the dashboard asks
 *   and sends the file again with the password in the `X-Collection-Password` header — never in the
 *   query string (logged), never in the job's parameters (persisted), never stored;
 * - a collection that names no host answers 422 `needsHost`; the dashboard asks, as for a bare
 *   Windows log export, and sends the host as `assetHost`.
 *
 * Then the zip is stored as evidence and its rows import under a job, re-opened from the stored copy
 * (the upload's spool file is removed when the request ends).
 */

export const COLLECTION_PASSWORD_HEADER = "x-collection-password";
const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const MAX_PASSWORD = 1024;

async function isZip(handle: FileHandle, name: string): Promise<boolean> {
  if (!/\.zip$/i.test(name)) return false;
  const head = Buffer.alloc(4);
  const { bytesRead } = await handle.read(head, 0, 4, 0);
  return bytesRead === 4 && head.equals(ZIP_MAGIC);
}

function typedPassword(req: Request): string | undefined {
  const v = req.headers[COLLECTION_PASSWORD_HEADER];
  return typeof v === "string" && v.length > 0 && v.length <= MAX_PASSWORD ? v : undefined;
}

function rowDeps(ctx: RouteContext): OfflineCollectionDeps & { stateDir: (caseId: string) => string } {
  return {
    stateDir: (caseId) => ctx.store.stateDir(caseId),
    ingestVeloArtifactMap: ctx.ingestVeloArtifactMap,
    ingestVeloArtifactFile: ctx.ingestVeloArtifactFile, // a result over the cap streams (#3356)
    maxMemberBytes: dropReadLimitsFromEnv().maxBytes,
    recordImportFailure: ctx.recordImportFailure,
    secrets: ctx.options.collectorBuildSecrets,
    activityLogStore: ctx.options.activityLogStore, // the import's activity entry (#3357)
    onActivity: ctx.options.onActivity,
    stagingRoot: join(ctx.store.casesRoot, EXPORT_STAGING_DIRNAME), // outside the case (#3336)
  };
}

/** True when the file was an offline collection and this answered the request. */
export async function tryImportOfflineCollection(
  ctx: RouteContext,
  req: Request,
  res: Response,
  input: ImportFromHandleInput,
): Promise<boolean> {
  const { caseId, handle, originalName } = input;
  if (!(await isZip(handle, originalName).catch(() => false))) return false;
  const deps = rowDeps(ctx);
  const body = (req.body ?? {}) as { assetHost?: unknown };
  const base: Omit<PrepareInput, "handle"> = {
    caseId,
    fileName: originalName,
    ...(typedPassword(req) ? { typedPassword: typedPassword(req) } : {}),
    ...(typeof body.assetHost === "string" ? { declaredHost: body.assetHost } : {}),
  };
  const prepared = await prepareOfflineCollection(deps, { ...base, handle });
  if (prepared.kind === "not-collection") return false;
  if (prepared.kind === "refused") {
    res.status(422).json({ error: prepared.reason, offlineCollection: true });
    return true;
  }
  if (prepared.kind === "needs-password") {
    res.status(422).json({ error: prepared.reason, offlineCollection: true, needsPassword: true });
    return true;
  }
  const { host, link } = prepared;
  await prepared.collection.close();
  if (!host) {
    res.status(422).json({
      error: "The collection names no host — say which host it came from",
      offlineCollection: true,
      needsHost: true,
    });
    return true;
  }
  const seq = await ctx.store.nextImportSeq(caseId);
  const storedName = `${String(seq).padStart(4, "0")}_${originalName.replace(/[^\w.-]+/g, "_").slice(0, 80)}`;
  const saved = await input.save(storedName);
  if (!saved) return true; // save answered (409: the bytes changed since their receipt)
  const importedAt = new Date().toISOString();
  await ctx.store.appendImport(caseId, {
    ...{ caseId, sequenceNumber: seq, importedAt, filename: storedName, originalName },
    ...{ rows: 0, bytes: saved.bytes },
  });
  ctx.options.onImport?.(caseId);
  const job = ctx.options.jobManager?.register({
    caseId,
    kind: "import",
    label: `velociraptor offline collection: ${storedName}`,
    files: [storedName],
  });
  await job?.ready;
  res.status(202).json({
    accepted: true,
    kind: "velociraptor-offline-collection",
    file: storedName,
    host,
    ...(link.note ? { note: link.note } : {}),
    ...(link.superTimelineOnly ? { superTimelineOnly: true } : {}),
  });
  void importStored(ctx, deps, { ...base, declaredHost: host }, storedName, job?.jobId);
  return true;
}

/** The background half: re-open the stored copy, import, settle the job. */
async function importStored(
  ctx: RouteContext,
  deps: OfflineCollectionDeps,
  base: Omit<PrepareInput, "handle">,
  storedName: string,
  jobId: string | undefined,
): Promise<void> {
  const jobs = ctx.options.jobManager;
  let handle: FileHandle | undefined;
  try {
    handle = await open(join(ctx.store.importsDir(base.caseId), storedName), "r");
    const prepared = await prepareOfflineCollection(deps, { ...base, handle });
    if (prepared.kind !== "ready")
      throw new Error(
        prepared.kind === "not-collection" ? "the stored copy is not a collection" : prepared.reason,
      );
    const size = (await handle.stat()).size;
    let result;
    try {
      result = await runOfflineCollection(deps, prepared, {
        caseId: base.caseId,
        ledger: {
          stateDir: join(ctx.store.stateDir(base.caseId), "offline-upload"),
          relpath: base.fileName,
          size,
          handle,
        },
        onProgress: (done, total, current) => jobId && jobs?.progress(jobId, done, total, current),
      });
    } finally {
      await prepared.collection.close();
    }
    ctx.serverLogger.info(`[import] ${base.caseId} ${storedName}: ${result.summary.text}`, {
      caseId: base.caseId,
    });
    if (!result.summary.ok || result.interrupted) throw new Error(result.interrupted ?? result.summary.text);
    if (jobId) await jobs?.finish(jobId);
    ctx.resynthesizeInBackground(base.caseId);
  } catch (err) {
    ctx.recordImportFailure(base.caseId, "velociraptor-offline", storedName, err);
    if (jobId) await jobs?.fail(jobId, err, { code: "import_failed", retryable: false });
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

/**
 * What the routes reach through RouteContext.offlineCollections (routes may not import composition).
 * `dropWatching`: the drop poller's own on/off state, read once at startup like the poller (#3424).
 */
export const offlineCollectionsPort = (dropWatching: boolean): OfflineCollectionsPort => ({
  // A hunt export is not a collection; it goes to the drop folder instead of the tool banner (#3424).
  upload: async (ctx, req, res, input) =>
    (await tryImportOfflineCollection(ctx, req, res, input)) ||
    (await tryQueueHuntExport(ctx, res, input, dropWatching)),
  unlock: (ctx, a) => unlockParkedCollection(rowDeps(ctx), a),
});
