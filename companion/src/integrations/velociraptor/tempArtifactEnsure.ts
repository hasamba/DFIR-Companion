/**
 * Restore before read (#3334 §3).
 *
 * Once a temporary artifact's definition is deleted, Velociraptor answers a read of its finished flow
 * or hunt with ZERO rows — lab-verified on 0.77.3 — so a re-import would record "found nothing" for
 * evidence that is still on the server. Registering the byte-identical definition again brings the
 * rows back. So, for every temporary artifact a read names, holding that name's SHARED lock for the
 * whole sequence (a delete waits for it, and it waits for a delete in progress):
 *
 *   1. check that the definition is on the server — every read, no cache;
 *   2. absent → register the recorded definition again (only on the server it was recorded on), confirm;
 *   3. read;
 *   4. zero rows → check again (another process may have deleted it meanwhile): absent → restore and
 *      read ONCE more, and after that a zero-row answer counts only if the definition is still there.
 *
 * Anything that cannot be restored THROWS: the read is then recorded as failed/unread by every caller
 * (re-import, auto-collect, Watson), never as a complete read of zero rows.
 *
 * Without a registry wired (tests, embeddings) and for every other artifact, the read runs unchanged.
 */
import { tempArtifactBase, tempArtifactLabel } from "../../analysis/veloTempArtifactName.js";
import type { TempArtifactRegistry } from "./tempArtifactRegistry.js";
import { presenceOf, type RunProgram } from "./tempArtifactLookups.js";

export interface EnsureDeps {
  registry?: TempArtifactRegistry;
  run: RunProgram;
  identity: () => Promise<{ id: string; readable: boolean }>;
  /** After a restore: the client's cached artifact catalog no longer matches the server. */
  onRestored?: () => void;
}

export function unrestorableMessage(name: string, reason: string): string {
  return (
    `The query for ${tempArtifactLabel(name)} is no longer on the Velociraptor server and could not be ` +
    `registered again (${reason}). Its results were not read.`
  );
}

const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));

async function restore(deps: EnsureDeps & { registry: TempArtifactRegistry }, name: string): Promise<void> {
  const fail = (reason: string): Error => new Error(unrestorableMessage(name, reason));
  const rec = await deps.registry.get(name);
  if (!rec) throw fail("this install has no record of its definition");
  const now = await deps.identity();
  if (!now.readable) throw fail("the Velociraptor API config cannot be read");
  if (now.id !== rec.serverIdentity) throw fail("it was recorded on a different server connection");
  let said = "";
  try {
    const res = await deps.run(
      `LET def = '''${rec.definition}'''\nSELECT artifact_set(definition=def) AS S FROM scope()`,
    );
    said = res.reason;
  } catch (e) {
    throw fail(message(e));
  }
  const after = await presenceOf(deps.run, name);
  if (after !== "present")
    throw fail(
      said || (typeof after === "object" ? after.failed : "Velociraptor did not keep the definition"),
    );
  if (rec.deletedAt) await deps.registry.clearDeleted(name);
  deps.onRestored?.();
}

/** Restore every absent name. `strict`: a failed presence check throws instead of being skipped. */
async function ensurePresent(
  deps: EnsureDeps & { registry: TempArtifactRegistry },
  names: readonly string[],
  strict: boolean,
): Promise<boolean> {
  let restored = false;
  for (const name of names) {
    const p = await presenceOf(deps.run, name);
    if (p === "present") continue;
    if (p === "absent") {
      await restore(deps, name);
      restored = true;
    } else if (strict) {
      throw new Error(
        `Could not check whether the query for ${tempArtifactLabel(name)} is still on the Velociraptor ` +
          `server (${p.failed}). Its results were not read.`,
      );
    }
  }
  return restored;
}

/** After the one retry: a zero-row answer stands only while every definition is still there. */
async function stillPresent(deps: EnsureDeps, names: readonly string[]): Promise<void> {
  for (const name of names) {
    const p = await presenceOf(deps.run, name);
    if (p === "present") continue;
    const reason = p === "absent" ? "it was removed again while it was being read" : p.failed;
    throw new Error(unrestorableMessage(name, reason));
  }
}

/** Run `read` for `refs`, restoring any temporary artifact among them first (see the file header). */
export async function readWithTempArtifacts<T extends { rows: unknown[] }>(
  deps: EnsureDeps,
  refs: readonly string[],
  read: () => Promise<T>,
): Promise<T> {
  const registry = deps.registry;
  const names = [...new Set(refs.map(tempArtifactBase).filter((n): n is string => !!n))];
  if (!registry || names.length === 0) return read();
  const d = { ...deps, registry };
  return registry.locks.sharedAll(names, async () => {
    await ensurePresent(d, names, false); // a failed pre-check is settled by the zero-row guard below
    const first = await read();
    if (first.rows.length) return first;
    if (!(await ensurePresent(d, names, true))) return first; // still there: a genuine empty result
    const second = await read();
    if (!second.rows.length) await stillPresent(d, names); // gone again after the restore: never "empty"
    return second;
  });
}
