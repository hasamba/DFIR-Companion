import type { Express, Request, Response } from "express";
import { join } from "node:path";
import { z } from "zod";
import type { RouteContext } from "./context.js";
import { listHeld } from "../analysis/dropHeldFiles.js";
import { DROP_ENCRYPTED } from "../analysis/dropScan.js";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";

const MAX_NAME_SEGMENT = 255; // the common filesystem limit for one path segment

/**
 * Encrypted Velociraptor offline collections parked in drop/_encrypted/ (#3336): no password from
 * the case's collector builds opened them, so the analyst types it here. The folder is the state.
 *
 * - GET lists the parked files.
 * - POST …/unlock `{ rel, password }` imports one with that password (tried with the case's build
 *   passwords). The password is used for this one attempt and never stored, logged or echoed. A wrong
 *   password answers 422 and leaves the file parked; otherwise the file moves to `_processed/` or
 *   `_failed/` like any other drop.
 */

const unlockSchema = z.object({
  rel: z.string().min(1).max(4096),
  password: z.string().min(1).max(1024),
});

async function caseVisible(ctx: RouteContext, req: Request, res: Response, caseId: string): Promise<boolean> {
  const meta = await ctx.store.getCaseMeta(caseId).catch(() => null);
  const visible = ctx.options.teamAuth?.visibleCaseIds(req);
  if (!meta || (visible && !visible.has(caseId))) {
    res.status(404).json({ error: `case ${caseId} does not exist` });
    return false;
  }
  if (meta.status === "closed" || meta.status === "archived") {
    res
      .status(423)
      .json({ error: `Case "${caseId}" is ${meta.status} — reopen it before importing evidence` });
    return false;
  }
  return true;
}

export function registerDropEncryptedRoutes(app: Express, ctx: RouteContext): void {
  const dropDir = (caseId: string): string => join(ctx.store.caseDir(caseId), "drop");

  app.get("/cases/:id/drop/encrypted", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const meta = await ctx.store.getCaseMeta(caseId).catch(() => null);
    const visible = ctx.options.teamAuth?.visibleCaseIds(req);
    if (!meta || (visible && !visible.has(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    try {
      const files = await listHeld(dropDir(caseId), DROP_ENCRYPTED);
      return res.status(200).json({ files: files.map((f) => ({ rel: f.rel, size: f.size })) });
    } catch (err) {
      return res
        .status(500)
        .json({ error: `could not read the encrypted collections: ${(err as Error).message}` });
    }
  });

  app.post("/cases/:id/drop/encrypted/unlock", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const port = ctx.offlineCollections;
    if (!port)
      return res.status(501).json({ error: "offline collection import is not available on this server" });
    if (!(await caseVisible(ctx, req, res, caseId))) return;
    if (ctx.options.teamAuth && !ctx.options.teamAuth.canWriteCase(req, caseId))
      return res.status(403).json({ error: "you need write access to this case to import evidence" });
    const parsed = unlockSchema.safeParse(req.body);
    const rel = parsed.success ? parsed.data.rel.replace(/\\/g, "/") : "";
    // A path segment over 255 characters names nothing on any filesystem. Refuse it here so the answer
    // is the same 400 on every OS: Windows reports such a name as ENOENT, not ENAMETOOLONG (#3794).
    const tooLong = rel.split("/").some((seg) => seg.length > MAX_NAME_SEGMENT);
    if (!parsed.success || tooLong || !rel.startsWith(`${DROP_ENCRYPTED}/`) || !isSafeDropRelpath(rel))
      return res.status(400).json({ error: `send { rel: "${DROP_ENCRYPTED}/…", password: "…" }` });
    if (ctx.dropScanning().has(caseId))
      return res.status(409).json({ error: "a drop sweep is in progress for this case, try again shortly" });
    ctx.dropScanning().add(caseId);
    try {
      const r = await port.unlock(ctx, {
        caseId,
        dropDir: dropDir(caseId),
        rel,
        password: parsed.data.password,
      });
      if (r.status === "wrong-password")
        return res.status(422).json({ error: r.reason, needsPassword: true });
      ctx.options.onDropStatus?.(caseId);
      const o = r.outcome;
      return res.status(200).json({
        ok: o.ok,
        movedTo: r.movedTo,
        ...(o.ok ? { note: o.warning ?? "" } : { error: o.reason ?? o.deferred ?? "import failed" }),
        ...(o.counts ? { counts: o.counts } : {}),
      });
    } catch (err) {
      // The parked file's open is the first fs step, so these codes mean the rel names nothing (#3794).
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return res.status(404).json({ error: "parked collection not found" });
      if (code === "ENAMETOOLONG" || code === "ENOTDIR")
        return res.status(400).json({ error: `send { rel: "${DROP_ENCRYPTED}/…", password: "…" }` });
      return res
        .status(500)
        .json({ error: `the collection could not be imported: ${(err as Error).message}` });
    } finally {
      ctx.dropScanning().delete(caseId);
    }
  });
}
