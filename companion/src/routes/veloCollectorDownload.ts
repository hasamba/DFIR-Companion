/**
 * Verify-before-serve for an offline collector's downloads (#3336). The companion keeps no copy of a
 * built collector, so each download re-reads it from the Velociraptor server — into a private temp
 * folder under the cases root's export staging (swept after a day if anything is ever left), hashing
 * as it goes. Only when the size AND SHA-256 match the build record is the file served; the folder is
 * deleted when the response ends. A mismatch sends no bytes.
 *
 *   GET …/collector-builds/:buildId/download   the collector program, or a Generic build's package
 *   GET …/collector-builds/:buildId/program    a Generic build's stock Velociraptor program (#3377)
 */
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { open, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import type { Express, Request, Response } from "express";
import type { RouteContext } from "./context.js";
import type { CollectorBuild, CollectorBuildStore } from "../analysis/collectorBuildStore.js";
import { logActivity } from "../analysis/activityLog.js";
import { createStagingDir, EXPORT_STAGING_DIRNAME } from "../storage/exportStaging.js";
import { CaseFrozenWhileWaitingError, frozenCaseRefusal, runUnfrozenExclusive } from "./importCaseGuard.js";
import { readCollectorUpload, type CollectorVelo } from "../integrations/velociraptor/collectorServer.js";
import { readProgram } from "../integrations/velociraptor/collectorProgram.js";
import { isSameServer, SERVER_CHANGED_ERROR } from "../integrations/velociraptor/collectorServerIdentity.js";

export const HASH_MISMATCH_ERROR =
  "The collector on the Velociraptor server no longer matches the one recorded for this build (different size or SHA-256); nothing was downloaded";
export const PROGRAM_HASH_MISMATCH_ERROR =
  "The Velociraptor program on the server no longer matches the one recorded for this build (different size or SHA-256); nothing was downloaded";

export type DownloadOutcome = { ok: true; dir: string } | { ok: false; status: number; error: string };

/** One file a build can serve: its recorded identity and how to stream it from the server. */
interface ServedFile {
  label: string; // "collector" / "Velociraptor program", for the activity line
  fileName: string;
  size: number;
  sha256: string;
  mismatch: string;
  read: (velo: CollectorVelo, onChunk: (chunk: Buffer) => Promise<void>) => Promise<number>;
}

function servedFile(b: CollectorBuild, which: "download" | "program"): ServedFile | undefined {
  if (b.state !== "ready" || !b.flowId || !b.uploadPath || !b.sha256) return undefined;
  if (which === "download")
    return {
      label: b.kind === "package" ? "collector package" : "collector",
      fileName: String(b.fileName),
      size: Number(b.size),
      sha256: b.sha256,
      mismatch: HASH_MISMATCH_ERROR,
      read: (velo, onChunk) =>
        readCollectorUpload(
          velo,
          String(b.flowId),
          { path: String(b.uploadPath), size: Number(b.size) },
          onChunk,
        ),
    };
  const p = b.program;
  if (!p) return undefined;
  return {
    label: "Velociraptor program",
    fileName: p.fileName,
    size: p.size,
    sha256: p.sha256,
    mismatch: PROGRAM_HASH_MISMATCH_ERROR,
    read: (velo, onChunk) => readProgram(velo, p, onChunk),
  };
}

/** The part of a FileHandle writeAll needs (tests pass a fake). */
export interface ChunkWriter {
  write(buffer: Buffer, offset: number, length: number): Promise<{ bytesWritten: number }>;
}

/** Write the whole chunk: a short write is continued, a write that makes no progress fails. */
export async function writeAll(file: ChunkWriter, chunk: Buffer): Promise<void> {
  let offset = 0;
  while (offset < chunk.length) {
    const { bytesWritten } = await file.write(chunk, offset, chunk.length - offset);
    if (!(bytesWritten > 0)) throw new Error("Could not write the downloaded file to the staging folder");
    offset += bytesWritten;
  }
}

export async function downloadVerified(
  ctx: RouteContext,
  velo: CollectorVelo,
  f: Pick<ServedFile, "size" | "sha256" | "mismatch" | "read">,
  openFile: typeof open = open,
): Promise<DownloadOutcome> {
  const dir = await createStagingDir(join(ctx.store.casesRoot, EXPORT_STAGING_DIRNAME), "collector-");
  const staged = join(dir, "collector.bin");
  let ok = false;
  try {
    const file = await openFile(staged, "wx", 0o600);
    const hash = createHash("sha256");
    let size: number;
    try {
      size = await f.read(velo, async (chunk) => {
        hash.update(chunk);
        await writeAll(file, chunk);
      });
    } finally {
      await file.close();
    }
    if (size !== f.size || hash.digest("hex") !== f.sha256)
      return { ok: false, status: 409, error: f.mismatch };
    // What is served is the staged file, so it is the staged file's size that must match (#3377).
    if ((await stat(staged)).size !== f.size)
      return {
        ok: false,
        status: 502,
        error: "The staged copy of the download is incomplete; nothing was downloaded",
      };
    ok = true;
    return { ok: true, dir };
  } catch (e) {
    return { ok: false, status: 502, error: (e as Error).message };
  } finally {
    if (!ok) await rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}

export function registerCollectorDownloadRoutes(
  app: Express,
  ctx: RouteContext,
  builds: CollectorBuildStore,
  setVelo: (b: CollectorBuild) => CollectorVelo | undefined,
): void {
  const serve = (which: "download" | "program") => async (req: Request, res: Response) => {
    const caseId = req.params.id;
    // A download writes an activity line, so it is a write: refused on a frozen case like the rest.
    const frozen = await frozenCaseRefusal(ctx.store, caseId, "downloading a collector");
    if (frozen) return res.status(423).json({ error: frozen });
    const b = await builds.get(caseId, req.params.buildId);
    if (!b) return res.status(404).json({ error: "build not found in this case" });
    const f = servedFile(b, which);
    if (!f)
      return res
        .status(409)
        .json({ error: b.state === "ready" ? "this build has no such file" : `the build is ${b.state}` });
    const velo = setVelo(b);
    if (!velo) return res.status(501).json({ error: "Velociraptor is no longer configured for this build" });
    // Another server behind the set: refuse, but keep the build ready (its password still opens the
    // collections the collector already made) — pointing the set back at the server serves it again.
    if (!(await isSameServer(velo, b.serverIdentity)))
      return res.status(409).json({ error: SERVER_CHANGED_ERROR });
    return sendVerified(ctx, res, caseId, b, f, await downloadVerified(ctx, velo, f));
  };
  app.get("/cases/:id/velociraptor/collector-builds/:buildId/download", serve("download"));
  app.get("/cases/:id/velociraptor/collector-builds/:buildId/program", serve("program"));
}

async function sendVerified(
  ctx: RouteContext,
  res: Response,
  caseId: string,
  b: CollectorBuild,
  f: ServedFile,
  outcome: DownloadOutcome,
) {
  const removeStaged = () =>
    outcome.ok ? rm(outcome.dir, { recursive: true, force: true }).catch(() => {}) : Promise.resolve();
  const note = outcome.ok
    ? `downloaded offline ${f.label} "${f.fileName}" (SHA-256 ${f.sha256})`
    : `${f.label} "${f.fileName}" download aborted: ${outcome.error}`;
  // The transfer took a while: the case may have closed meanwhile. Re-check it under the case state
  // lock, and record + start the response only while it is still open (#3336).
  try {
    await runUnfrozenExclusive(
      ctx,
      caseId,
      async () => {
        await logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
          category: "hunt",
          action: outcome.ok ? "collector-download" : "collector-download-failed",
          detail: note,
        });
        if (!outcome.ok) return;
        res.writeHead(200, {
          "content-type": "application/octet-stream",
          "content-length": String(f.size),
          "content-disposition": `attachment; filename="${f.fileName.replace(/["\\\r\n]/g, "_")}"`,
        });
      },
      "downloading a collector",
    );
  } catch (e) {
    await removeStaged();
    if (!(e instanceof CaseFrozenWhileWaitingError)) throw e;
    const closed = await frozenCaseRefusal(ctx.store, caseId, "downloading a collector");
    return res.status(423).json({ error: closed ?? e.message });
  }
  if (!outcome.ok) return res.status(outcome.status).json({ error: outcome.error });
  const cleanup = () => void removeStaged();
  const stream = createReadStream(join(outcome.dir, "collector.bin"));
  stream.on("close", cleanup);
  stream.on("error", () => res.destroy());
  res.on("close", () => stream.destroy()); // a client that hangs up still removes the temp copy
  stream.pipe(res);
}
