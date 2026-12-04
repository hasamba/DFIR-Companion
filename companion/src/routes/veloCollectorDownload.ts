/**
 * Verify-before-serve for an offline collector download (#3336). The companion keeps no copy of a
 * built collector, so each download re-reads it from the Velociraptor server — into a private temp
 * folder under the cases root's export staging (swept after a day if anything is ever left), hashing
 * as it goes. Only when the size AND SHA-256 match the build record is the file served; the caller
 * deletes the folder when the response ends. A mismatch sends no bytes.
 */
import { createHash } from "node:crypto";
import { open, rm } from "node:fs/promises";
import { join } from "node:path";
import type { RouteContext } from "./context.js";
import type { CollectorBuild } from "../analysis/collectorBuildStore.js";
import { createStagingDir, EXPORT_STAGING_DIRNAME } from "../storage/exportStaging.js";
import { readCollectorUpload, type CollectorVelo } from "../integrations/velociraptor/collectorServer.js";

export const HASH_MISMATCH_ERROR =
  "The collector on the Velociraptor server no longer matches the one recorded for this build (different size or SHA-256); nothing was downloaded";

export type DownloadOutcome = { ok: true; dir: string } | { ok: false; status: number; error: string };

export async function downloadVerified(
  ctx: RouteContext,
  velo: CollectorVelo,
  b: CollectorBuild,
): Promise<DownloadOutcome> {
  const dir = await createStagingDir(join(ctx.store.casesRoot, EXPORT_STAGING_DIRNAME), "collector-");
  let ok = false;
  try {
    const file = await open(join(dir, "collector.bin"), "wx", 0o600);
    const hash = createHash("sha256");
    let size: number;
    try {
      size = await readCollectorUpload(
        velo,
        String(b.flowId),
        { path: String(b.uploadPath), size: Number(b.size) },
        async (chunk) => {
          hash.update(chunk);
          await file.write(chunk);
        },
      );
    } finally {
      await file.close();
    }
    if (size !== b.size || hash.digest("hex") !== b.sha256)
      return { ok: false, status: 409, error: HASH_MISMATCH_ERROR };
    ok = true;
    return { ok: true, dir };
  } catch (e) {
    return { ok: false, status: 502, error: (e as Error).message };
  } finally {
    if (!ok) await rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}
