/**
 * Import a Velociraptor offline collection zip (#3336) — the one flow behind the drop folder, the
 * drop folder's "enter the password" action and the dashboard upload. It opens the zip
 * (composition/offlineCollectionOpen.ts), settles the host and the collector link, and imports the
 * rows (composition/offlineCollectionRows.ts).
 *
 * The host comes from the collection's own metadata (`client_info.json`, then
 * `collection_context.json`), else from what the analyst declared for this file (an `asset=<HOST>/`
 * drop folder, the upload's host prompt). Never from the file name.
 */
import type { FileHandle } from "node:fs/promises";
import {
  linkCollectorBuild,
  NO_COLLECTOR_BUILDS,
  type CollectorBuildSecrets,
  type CollectorLink,
} from "../analysis/ingest/collectorBuildMatch.js";
import { logActivity, type ActivityLogStore } from "../analysis/activityLog.js";
import { COLLECTOR_BUILD_TARGET } from "../analysis/collectorBuildStore.js";
import { logLine } from "../logging/serverLogger.js";
import { listZipMembers, openZip } from "../storage/zipMembers.js";
import { huntZipId, openHuntZipLedger, type MemberOutcome } from "./dropHuntZipLedger.js";
import {
  COLLECTION_MAX_ENTRIES,
  openOfflineCollection,
  type OpenCollection,
} from "./offlineCollectionOpen.js";
import {
  importCollectionResults,
  summarizeCollection,
  type CollectionRowsDeps,
  type CollectionSummary,
} from "./offlineCollectionRows.js";

export interface OfflineCollectionDeps extends CollectionRowsDeps {
  /** The case's collector builds and their passwords; none when not wired. */
  secrets?: CollectorBuildSecrets;
  /** Where the settled import's "import" activity entry goes (#3357); none when not wired. */
  activityLogStore?: ActivityLogStore;
  onActivity?: (caseId: string) => void;
  /** Where a decrypted `data.zip` is staged: outside every case (see OpenCollectionInput). */
  stagingRoot: string;
}

export interface PrepareInput {
  caseId: string;
  handle: FileHandle;
  /** The zip's file name (the collector-build suffix is read from it). */
  fileName: string;
  typedPassword?: string;
  /** The host the analyst declared for this file, used only when the collection names none. */
  declaredHost?: string;
}

export interface ReadyCollection {
  kind: "ready";
  collection: OpenCollection;
  host: string;
  link: CollectorLink;
}

export type Prepared =
  | { kind: "not-collection" }
  | { kind: "refused"; reason: string }
  | { kind: "needs-password"; reason: string }
  | ReadyCollection;

/** Open the zip and settle host and link; a ready collection must be `close()`d by the caller. */
export async function prepareOfflineCollection(
  deps: OfflineCollectionDeps,
  input: PrepareInput,
): Promise<Prepared> {
  const secrets = deps.secrets ?? NO_COLLECTOR_BUILDS;
  const builds = await secrets(input.caseId).catch((err: unknown) => {
    logLine(`[offline-collection] ${input.caseId}: collector builds unavailable — ${(err as Error).message}`);
    return [];
  });
  const opened = await openOfflineCollection({
    handle: input.handle,
    fileName: input.fileName,
    builds,
    stagingRoot: deps.stagingRoot,
    ...(input.typedPassword ? { typedPassword: input.typedPassword } : {}),
  });
  if (opened.kind !== "open") return opened;
  const c = opened.collection;
  const host = c.host || (input.declaredHost ?? "").trim();
  return {
    kind: "ready",
    collection: c,
    host,
    link: linkCollectorBuild(input.fileName, builds, c.requested, c.opener),
  };
}

export interface RunInput {
  caseId: string;
  /** The outer zip's identity for the ledger: its path (drop relpath or upload name) and size. */
  ledger: { stateDir: string; relpath: string; size: number; handle: FileHandle };
  onProgress?: (done: number, total: number, current?: string) => void;
}

/** Import a ready collection's rows; resumable through the outer zip's ledger. */
export async function runOfflineCollection(
  deps: OfflineCollectionDeps,
  ready: ReadyCollection,
  input: RunInput,
): Promise<{ summary: CollectionSummary; interrupted?: string }> {
  // The ledger is keyed by the OUTER zip's central directory: the same bytes resume, others start over.
  const outer = await listZipMembers(await openZip(input.ledger.handle), COLLECTION_MAX_ENTRIES);
  const id = huntZipId(input.ledger.relpath, input.ledger.size, outer);
  const ledger = await openHuntZipLedger(input.ledger.stateDir, id, {
    relpath: input.ledger.relpath,
    size: input.ledger.size,
  });
  // A snapshot, not the live map: recording this run's files mutates `ledger.done` (#3367).
  const before = new Set(ledger.done.keys());
  const r = await importCollectionResults(deps, {
    caseId: input.caseId,
    collection: ready.collection,
    host: ready.host,
    link: ready.link,
    ledger,
    idBase: `offline-${id.slice(0, 16)}`,
    source: input.ledger.relpath,
    ...(input.onProgress ? { onProgress: input.onProgress } : {}),
  });
  const summary = summarizeCollection(ready.collection, r.done, { host: ready.host, link: ready.link });
  // An interrupted run resumes later, and that run writes the entry: one per settled import.
  if (!r.interrupted) {
    const thisRun = [...r.done].filter(([path]) => !before.has(path)).map(([, o]) => o);
    const detail = runActivityText(summary, thisRun, ready, before);
    await logCollectionActivity(deps, input.caseId, { ...summary, text: detail }, ready.link);
  }
  return { summary, ...(r.interrupted ? { interrupted: r.interrupted } : {}) };
}

/**
 * The activity line for THIS run (#3367). The summary describes the whole collection, earlier runs
 * included (the ledger), so a run that attempted nothing — every result file was already in the
 * case — says so instead of repeating "N of N imported". Otherwise the summary, plus the rows this
 * run added when every one of its files reported counts.
 */
function runActivityText(
  summary: CollectionSummary,
  thisRun: readonly MemberOutcome[],
  ready: ReadyCollection,
  before: ReadonlySet<string>,
): string {
  const results = ready.collection.plan.results;
  if (thisRun.length === 0 && results.length > 0) {
    const alreadyDone = results.filter((r) => before.has(r.path)).length;
    const host = ready.host
      ? `host ${ready.host}`
      : "no host in the collection metadata — rows keep their own host fields";
    return `Velociraptor offline collection: already imported — nothing new (${alreadyDone} result file(s) already in the case) — ${host}`;
  }
  const ok = thisRun.filter((o) => o.ok);
  if (ok.length === 0 || ok.some((o) => !o.counts)) return summary.text;
  const added = ok.reduce((n, o) => n + (o.counts?.added ?? 0), 0);
  return `${summary.text} — +${added} new event(s)`;
}

/**
 * The settled import's one "import" activity entry (#3357). Every entry point (upload, import from
 * path, drop folder, a parked collection's password) comes through runOfflineCollection, so all of
 * them get it. A confirmed collector link names its build as the target, like the build's own entry;
 * a provisional link names none (its note is in the summary). Never rejects: an audit-line failure
 * never fails an import that already landed.
 */
async function logCollectionActivity(
  deps: OfflineCollectionDeps,
  caseId: string,
  summary: CollectionSummary,
  link: CollectorLink,
): Promise<void> {
  const build = link.build;
  await logActivity(deps.activityLogStore, deps.onActivity, caseId, {
    category: "import",
    action: "import",
    detail: build ? `${summary.text} — collector build ${build.buildId}` : summary.text,
    outcome: summary.ok ? "success" : "error",
    ...(build ? { targetType: COLLECTOR_BUILD_TARGET, targetId: build.buildId } : {}),
  });
}
