/**
 * Preview and run the temporary-artifact cleanup for one server set (#3334 §4).
 *
 * The preview lists ONLY the names in the set's registry — this install's own launches — each marked
 * "will delete" or "kept: <reason>". A run re-checks every requested name under its EXCLUSIVE lock (the
 * preview may be stale: a relaunch in between makes it ineligible again), then deletes the definition.
 * Only the definition is removed; hunts, flows and their results stay. A delete is never rolled back:
 * a failed save of `deletedAt` or a failed audit write is reported, not undone.
 */
import { tempArtifactLabel } from "../../analysis/veloTempArtifactName.js";
import {
  judge,
  keptText,
  launchesOf,
  screen,
  type KeptReason,
  type Presence,
  type Verdict,
} from "./tempArtifactEligibility.js";
import {
  deleteDefinition,
  lookupLaunches,
  presenceBatch,
  presenceOf,
  type RunProgram,
} from "./tempArtifactLookups.js";
import type { TempArtifactRecord, TempArtifactRegistry, TempLaunch } from "./tempArtifactRegistry.js";

export interface CleanupAuditEntry {
  source: "manual" | "sweep";
  setId: string;
  setName: string;
  deleted: string[];
  failed: number;
}

export interface CleanupDeps {
  run: RunProgram;
  identity: () => Promise<{ id: string; readable: boolean }>;
  registry: TempArtifactRegistry;
  /** The other server sets' registries: their launches of the same name on the same server count too. */
  siblings?: readonly TempArtifactRegistry[];
  setId: string;
  setName: string;
  retentionDays: number;
  now?: () => number;
  /** Write the audit entry; resolves to a warning when it could not be written. */
  audit: (entry: CleanupAuditEntry) => Promise<string | undefined>;
}

export interface PreviewItem {
  name: string;
  label: string;
  lastLaunchedAt: string;
  launches: number;
  eligible: boolean;
  reason?: KeptReason | "already-removed";
  text?: string; // what the analyst reads: "kept until …", "flow F.x on C.y has not finished", …
}

export interface CleanupResult {
  deleted: string[];
  kept: Array<{ name: string; reason: string; text?: string }>;
  failed: Array<{ name: string; error: string }>;
  saveWarning?: string;
  auditWarning?: string;
}

async function siblingLaunches(deps: CleanupDeps, rec: TempArtifactRecord): Promise<TempLaunch[]> {
  const out: TempLaunch[] = [];
  for (const s of deps.siblings ?? []) {
    const other = await s.get(rec.name).catch(() => undefined);
    if (other && other.serverIdentity === rec.serverIdentity) out.push(...other.launches);
  }
  return out;
}

async function evaluate(
  deps: CleanupDeps,
  rec: TempArtifactRecord,
  identity: { id: string; readable: boolean },
  presence: Presence,
): Promise<Verdict> {
  const now = (deps.now ?? Date.now)();
  const siblings = await siblingLaunches(deps, rec);
  const input = { record: rec, unsaved: deps.registry.isUnsaved(rec.name), identity, presence, now };
  const screened = screen({ ...input, siblingLaunches: siblings, retentionDays: deps.retentionDays });
  if (screened) return screened;
  const launches = launchesOf({ record: rec, siblingLaunches: siblings });
  return judge(launches, await lookupLaunches(deps.run, rec.name, launches), now);
}

function toItem(rec: TempArtifactRecord, v: Verdict): PreviewItem {
  const base = {
    name: rec.name,
    label: tempArtifactLabel(rec.name),
    lastLaunchedAt: rec.lastLaunchedAt,
    launches: rec.launches.length,
  };
  if (v.status === "eligible") return { ...base, eligible: true };
  const reason = v.status === "already-removed" ? "already-removed" : v.reason;
  return { ...base, eligible: false, reason, text: v.text };
}

/** Every temporary artifact this install recorded for the set, newest launch first. */
export async function previewCleanup(deps: CleanupDeps): Promise<{ items: PreviewItem[] }> {
  const records = [...(await deps.registry.list())].sort((a, b) =>
    b.lastLaunchedAt.localeCompare(a.lastLaunchedAt),
  );
  if (!records.length) return { items: [] };
  const [identity, batch] = await Promise.all([deps.identity(), presenceBatch(deps.run)]);
  const items: PreviewItem[] = [];
  for (const rec of records) {
    const presence: Presence = batch.ok
      ? batch.names.has(rec.name)
        ? "present"
        : "absent"
      : { failed: batch.message };
    items.push(toItem(rec, await evaluate(deps, rec, identity, presence)));
  }
  return { items };
}

type Outcome =
  | { kind: "deleted"; saved: boolean }
  | { kind: "kept"; reason: string; text?: string }
  | { kind: "failed"; error: string };

async function cleanOne(deps: CleanupDeps, name: string): Promise<Outcome> {
  if (!(await deps.registry.get(name)))
    return { kind: "kept", reason: "not-tracked", text: keptText.notTracked };
  return deps.registry.locks.exclusive(name, async () => {
    const rec = await deps.registry.get(name); // fresh: a launch may have finished while we waited
    if (!rec) return { kind: "kept", reason: "not-tracked", text: keptText.notTracked };
    const identity = await deps.identity();
    const v = await evaluate(deps, rec, identity, await presenceOf(deps.run, name));
    if (v.status !== "eligible") {
      return {
        kind: "kept",
        reason: v.status === "already-removed" ? "already-removed" : v.reason,
        text: v.text,
      };
    }
    const del = await deleteDefinition(deps.run, name);
    if (!del.ok) return { kind: "failed", error: del.error };
    const { saved } = await deps.registry.markDeleted(name, new Date((deps.now ?? Date.now)()).toISOString());
    return { kind: "deleted", saved };
  });
}

/** Delete the requested names that are still eligible. Unknown names come back kept as not-tracked. */
export async function runCleanup(
  deps: CleanupDeps,
  names: readonly string[],
  source: CleanupAuditEntry["source"],
): Promise<CleanupResult> {
  const out: CleanupResult = { deleted: [], kept: [], failed: [] };
  let unsaved = 0;
  for (const name of [...new Set(names)]) {
    let r: Outcome;
    try {
      r = await cleanOne(deps, name);
    } catch (e) {
      r = { kind: "failed", error: e instanceof Error ? e.message : String(e) };
    }
    if (r.kind === "deleted") {
      out.deleted.push(name);
      if (!r.saved) unsaved++;
    } else if (r.kind === "kept")
      out.kept.push({ name, reason: r.reason, ...(r.text ? { text: r.text } : {}) });
    else out.failed.push({ name, error: r.error });
  }
  if (unsaved)
    out.saveWarning = `${unsaved} deleted artifact(s) could not be marked as removed in the registry; they show as already removed next time.`;
  const entry = {
    source,
    setId: deps.setId,
    setName: deps.setName,
    deleted: out.deleted,
    failed: out.failed.length,
  };
  const auditWarning = await deps
    .audit(entry)
    .catch((e: unknown) => (e instanceof Error ? e.message : String(e)));
  if (auditWarning) out.auditWarning = auditWarning;
  return out;
}

/** The text of one audit entry (the detail column / log line). */
export function cleanupAuditDetail(e: CleanupAuditEntry): string {
  const names = e.deleted.length ? e.deleted.join(", ") : "none";
  return `velociraptor: set=${JSON.stringify(e.setName)} deleted=${names} failed=${e.failed}`;
}

export interface CleanupAuditSinks {
  /** The team-auth audit table (team mode only); throws when the row cannot be written. */
  addAudit?: (action: string, targetId: string, detail: string) => void;
  /** The server log, at warning level so an info-only log setting never drops it. */
  log: (line: string) => void;
}

/**
 * One audit entry per run: the team-auth audit table when team mode is on (the place every other
 * server-set administration action is audited), and always a server-log line. A server set has no
 * case, so the per-case activity log cannot hold it. Resolves to a warning when the table write failed.
 */
export async function writeCleanupAudit(
  entry: CleanupAuditEntry,
  sinks: CleanupAuditSinks,
): Promise<string | undefined> {
  const action = entry.source === "sweep" ? "temp-artifact-sweep" : "temp-artifact-cleanup";
  const detail = cleanupAuditDetail(entry);
  sinks.log(`[velociraptor] ${action} id=${entry.setId} ${detail}`);
  if (!sinks.addAudit) return undefined;
  try {
    sinks.addAudit(action, entry.setId, detail);
    return undefined;
  } catch (e) {
    const warning = `The audit entry was not written: ${e instanceof Error ? e.message : String(e)}`;
    sinks.log(`[velociraptor] AUDIT NOT WRITTEN — ${warning}`);
    return warning;
  }
}
