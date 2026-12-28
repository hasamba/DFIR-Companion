import type { Response } from "express";
import { randomBytes } from "node:crypto";
import { mkdir, rename, stat, unlink } from "node:fs/promises";
import { join } from "node:path";
import { copyHandleHashed } from "../storage/handleCopy.js";
import { listZipMembers, openZip } from "../storage/zipMembers.js";
import { dropReviewStoreFor } from "../analysis/dropReviewStore.js";
import { planHuntExports } from "../analysis/veloHuntLayout.js";
import type { RouteContext } from "../routes/context.js";
import type { ImportFromHandleInput } from "../routes/importFromHandle.js";
import { CHANGED_WHILE_IMPORTING } from "../routes/receiptedFile.js";

/**
 * A Velociraptor HUNT export zip sent to the dashboard's upload (#3424). Hunt exports import through
 * the drop folder (#2714: one copy of each artifact, held oversized results, the drop log, resume
 * after a restart), so the upload does not import it a second way: it copies the zip into the case's
 * `drop/` and the drop sweep imports it from there. Before this, the upload answered 400 "not a
 * collection" and the dashboard showed the raw-evidence banner, which offered SO-CRATES for a `.zip`.
 *
 * The upload route has already written the custody receipt; the copy is checked against its hash.
 * The copy is written under `state/` first and renamed into `drop/` whole, so the sweep never sees a
 * half-written zip, and its name carries a random suffix, so it never replaces a file already there.
 */

export const HUNT_UPLOAD_KIND = "velociraptor-hunt-export";
const UPLOAD_TMP_DIR = "hunt-upload-tmp";

async function isHuntExportZip(input: ImportFromHandleInput): Promise<boolean> {
  if (!/\.zip$/i.test(input.originalName)) return false;
  try {
    const zip = await openZip(input.handle); // never zip.close(): it closes the caller's descriptor
    const names = (await listZipMembers(zip)).filter((m) => !m.dir).map((m) => m.name);
    return planHuntExports(names).length > 0;
  } catch {
    return false; // not readable as a zip: the usual routing names what is wrong
  }
}

function dropName(originalName: string): string {
  const base = originalName
    .replace(/\.zip$/i, "")
    .replace(/[^\w.-]+/g, "_")
    .slice(0, 80);
  return `${base}-upload-${randomBytes(4).toString("hex")}.zip`;
}

/** True when the upload was a hunt export zip and the request has been answered. */
export async function tryQueueHuntExport(
  ctx: RouteContext,
  res: Response,
  input: ImportFromHandleInput,
  dropWatching: boolean,
): Promise<boolean> {
  if (!(await isHuntExportZip(input))) return false;
  if (!dropWatching) {
    res.status(422).json({
      error:
        "This is a Velociraptor hunt export. Hunt exports import through the case drop folder, " +
        "which is turned off (DFIR_DROP_ENABLED=off). Turn it on in Settings, then import again.",
      offlineCollection: true, // the dashboard shows this sentence instead of the tool banner
    });
    return true;
  }
  const { caseId } = input;
  const dropDir = join(ctx.store.caseDir(caseId), "drop"); // dropFolder.ts dropDirOf (not imported: cycle)
  const tmpDir = join(ctx.store.stateDir(caseId), UPLOAD_TMP_DIR);
  const name = dropName(input.originalName);
  const tmp = join(tmpDir, name);
  await mkdir(tmpDir, { recursive: true });
  await mkdir(dropDir, { recursive: true });
  try {
    const copy = await copyHandleHashed(input.handle, tmp);
    // The copy must hash what the custody receipt names: the spool sits in a shared folder (#2111).
    if (input.receiptedSha256 && copy.sha256 !== input.receiptedSha256) {
      await unlink(tmp).catch(() => undefined);
      res.status(409).json({ error: CHANGED_WHILE_IMPORTING });
      return true;
    }
    // The Import button is the analyst's choice, so the drop review does not ask again (#4334). First, so
    // no sweep sees the file without it; rename keeps the size and time.
    const { size, mtimeMs } = await stat(tmp);
    await dropReviewStoreFor(ctx.store).admit(caseId, [{ relpath: name, size, mtimeMs }]);
    await rename(tmp, join(dropDir, name));
  } catch (err) {
    await unlink(tmp).catch(() => undefined);
    ctx.recordImportFailure(caseId, HUNT_UPLOAD_KIND, input.originalName, err);
    res.status(500).json({ error: `could not queue the hunt export: ${(err as Error).message}` });
    return true;
  }
  ctx.serverLogger.info(`[import] ${caseId} ${input.originalName}: hunt export queued as drop/${name}`, {
    caseId,
  });
  res.status(202).json({
    accepted: true,
    kind: HUNT_UPLOAD_KIND,
    file: name,
    note: "Velociraptor hunt export: queued in the case drop folder, which imports it in the background (see the Drop banner)",
  });
  return true;
}
