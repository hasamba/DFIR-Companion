/**
 * Clean up the temporary Velociraptor artifacts this install launched on one server set (#3334).
 *
 *   GET  /server-sets/:setId/velo-temp-artifacts           global admin: the preview
 *   POST /server-sets/:setId/velo-temp-artifacts/cleanup   global admin: delete the confirmed names
 *
 * The POST re-checks every name before it deletes it (the preview may be stale), so a name that
 * became ineligible in between comes back as kept. 501 when the set has no Velociraptor or the
 * registry is not wired, 404 for an unknown set, 409 when the set does not resolve (an unreadable
 * store). Every run writes one audit entry.
 */
import type { Express, Request, Response } from "express";
import { requestAuthentication } from "../auth/types.js";
import { isTempArtifactName } from "../analysis/veloTempArtifactName.js";
import {
  previewCleanup,
  runCleanup,
  type CleanupAuditSinks,
} from "../integrations/velociraptor/tempArtifactCleanup.js";
import { cleanupDepsFor } from "../integrations/velociraptor/tempArtifactCleanupDeps.js";
import type { RouteContext } from "./context.js";
import { isInstanceAdministrator } from "./instanceAdmin.js";
import { resolveSetVelo } from "./veloServers.js";

export const MAX_CLEANUP_NAMES = 500;
const NOT_ADMIN = "Only an administrator can clean up temporary artifacts.";
const UNAVAILABLE = "The temporary-artifact cleanup is not available.";
const NOT_FOUND = "Server set not found.";

/** True only when the store reads and has no such set; an unreadable store is left to the resolver (409). */
function isUnknownSet(sets: { has(id: string): boolean }, setId: string): boolean {
  try {
    return !sets.has(setId);
  } catch {
    return false;
  }
}

/** The body's names, or why they are refused: 1..500 entries, each a whole temporary artifact name. */
export function parseCleanupNames(
  body: unknown,
): { ok: true; names: string[] } | { ok: false; error: string } {
  const names = (body as { names?: unknown } | null)?.names;
  if (!Array.isArray(names) || names.length < 1 || names.length > MAX_CLEANUP_NAMES)
    return { ok: false, error: `names must be a list of 1 to ${MAX_CLEANUP_NAMES} artifact names` };
  if (!names.every((n) => typeof n === "string" && isTempArtifactName(n)))
    return { ok: false, error: "every name must be a Companion temporary artifact name" };
  return { ok: true, names: names as string[] };
}

function sinksFor(ctx: RouteContext, req: Request): CleanupAuditSinks {
  const auth = requestAuthentication(req);
  const store = ctx.options.teamAuth?.store;
  const actor = auth?.kind === "session" ? auth.identity : undefined;
  return {
    log: (line) => ctx.serverLogger.warn(line),
    ...(store
      ? {
          addAudit: (action, target, detail) => void store.addAudit(actor, action, target, undefined, detail),
        }
      : {}),
  };
}

/** The set's cleanup deps, or the refusal already sent. */
function depsFor(ctx: RouteContext, req: Request, res: Response) {
  if (!isInstanceAdministrator(ctx, req)) return void res.status(403).json({ error: NOT_ADMIN });
  const registries = ctx.options.veloTempArtifacts;
  const sets = ctx.options.serverSetStore;
  if (!registries || !sets) return void res.status(501).json({ error: UNAVAILABLE });
  const requested = String(req.params.setId ?? "");
  if (isUnknownSet(sets, requested)) return void res.status(404).json({ error: NOT_FOUND });
  const target = resolveSetVelo(ctx, requested);
  if (!target.ok) return void res.status(target.status).json({ error: target.error });
  const { client, setId, setName } = target.vc;
  const allSetIds = sets.list().map((s) => s.id);
  return cleanupDepsFor({ client, registries, setId, setName, allSetIds, sinks: sinksFor(ctx, req) });
}

const failure = (res: Response, ctx: RouteContext, err: unknown): Response => {
  const msg = err instanceof Error ? err.message : String(err);
  ctx.serverLogger.warn(`[velociraptor] temp-artifact cleanup failed: ${msg}`);
  return res.status(502).json({ error: msg });
};

export function registerServerSetTempArtifactRoutes(app: Express, ctx: RouteContext): void {
  app.get("/server-sets/:setId/velo-temp-artifacts", async (req: Request, res: Response) => {
    const deps = depsFor(ctx, req, res);
    if (!deps) return;
    try {
      return res.json(await previewCleanup(deps));
    } catch (err) {
      return failure(res, ctx, err);
    }
  });

  app.post("/server-sets/:setId/velo-temp-artifacts/cleanup", async (req: Request, res: Response) => {
    if (!isInstanceAdministrator(ctx, req)) return res.status(403).json({ error: NOT_ADMIN });
    const parsed = parseCleanupNames(req.body);
    if (!parsed.ok) return res.status(400).json({ error: parsed.error });
    const deps = depsFor(ctx, req, res);
    if (!deps) return;
    try {
      return res.json(await runCleanup(deps, parsed.names, "manual"));
    } catch (err) {
      return failure(res, ctx, err);
    }
  });
}
