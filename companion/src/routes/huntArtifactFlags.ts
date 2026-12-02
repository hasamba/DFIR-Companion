// #3211: mark fleet and technique hunt suggestions that call an artifact the case's Velociraptor
// server does not have. The hunt is kept; the dashboard shows "artifact not on this server" and holds
// Deploy until the analyst edits the VQL. No prompt change — this runs on the model's answer.
//
// The catalog is the same one the playbook hunts read (`listClientArtifacts()`, cached briefly by the
// client). It is read only when a suggestion actually calls an artifact, so a raw-plugin answer costs
// no Velociraptor call. With no Velociraptor on the case, or a failed read, nothing is flagged.
import {
  anyArtifactCall,
  flagUnknownArtifacts,
  type ArtifactFlagged,
} from "../analysis/ai/huntArtifactCheck.js";
import type { RouteContext } from "./context.js";
import { resolveCaseVelo } from "./veloServers.js";

/**
 * The case server's callable client-side artifact names, or [] when there is no Velociraptor or the
 * CLIENT read fails. A client query may call a CLIENT_EVENT artifact by name too, so those count as
 * present (a missing event list only narrows the set; it never blocks the check).
 */
async function caseArtifactNames(ctx: RouteContext, caseId: string): Promise<string[]> {
  const r = resolveCaseVelo(ctx, caseId);
  if (!r.ok) return [];
  try {
    const [client, events] = await Promise.all([
      r.vc.client.listClientArtifacts(),
      r.vc.client.listClientArtifacts("client_event").catch(() => []),
    ]);
    return [...client, ...events].map((a) => a.name);
  } catch (err) {
    ctx.serverLogger.warn(
      `[hunts] could not read the Velociraptor artifact list, so no hunt is checked against it: ${(err as Error).message}`,
      { caseId },
    );
    return [];
  }
}

/** The suggestions, each one that calls an artifact missing from the case's server flagged. */
export async function flagHuntArtifacts<T extends { vql: string }>(
  ctx: RouteContext,
  caseId: string,
  suggestions: readonly T[],
): Promise<ArtifactFlagged<T>[]> {
  if (!anyArtifactCall(suggestions)) return suggestions.map((s) => ({ ...s }));
  const flagged = flagUnknownArtifacts(suggestions, await caseArtifactNames(ctx, caseId));
  const missing = [...new Set(flagged.flatMap((s) => s.unknownArtifacts ?? []))];
  if (missing.length)
    ctx.serverLogger.info(
      `[hunts] ${flagged.filter((s) => s.unknownArtifacts).length} suggestion(s) name an artifact not on this server: ${missing.join(", ")}`,
      { caseId },
    );
  return flagged;
}

/** A fleet-hunt result with its VQL suggestions flagged; copy-ready language hunts and notes untouched. */
export async function withArtifactFlags<R extends { suggestions: readonly { vql: string }[] }>(
  ctx: RouteContext,
  caseId: string,
  result: R,
): Promise<R> {
  return { ...result, suggestions: await flagHuntArtifacts(ctx, caseId, result.suggestions) };
}
