// One LTH Linux run, around the ordinary bundle launch:
//   before — read the upstream repo, bring the server's LTH.* artifacts up to date, choose what to hunt;
//   after  — build the repo's notebooks for the hunt that launched.
// The launch itself (labels, OS, timeout, expiry, auto-collect) is the run-bundle route's, unchanged.

import type { HuntUpstreamRecord } from "../../../analysis/bundleUpstream.js";
import { fetchLthSnapshot, LTH_REPO, mainArtifacts, type LthSnapshot } from "./lthRepo.js";
import { lthNotebookProgram, parseLthNotebook } from "./lthNotebook.js";
import { syncLthArtifacts, type LthSyncClient, type LthSyncResult } from "./lthSync.js";

const NOTEBOOK_TIMEOUT_MS = 300_000; // a notebook's VQL cells run as they are written
const MAX_SKIPPED_NAMED = 10; // keeps the layout note to one readable log line

export interface LthPrepared {
  snapshot: LthSnapshot;
  sync: LthSyncResult;
  /** The artifacts to hunt. */
  artifacts: string[];
  /** Lines for the run log. */
  notes: string[];
}

/**
 * Read the upstream and sync the server. An unedited bundle hunts every main artifact the repo has
 * now, so a new upstream folder is hunted without a release; an edited one hunts the analyst's list.
 */
export async function prepareLthRun(
  client: LthSyncClient,
  bundle: { artifacts: readonly string[]; customized?: boolean },
  fetchFn: typeof fetch = fetch,
): Promise<LthPrepared> {
  const snapshot = await fetchLthSnapshot(fetchFn);
  const sync = await syncLthArtifacts(client, snapshot);
  const { mains, problems } = mainArtifacts(snapshot.artifacts);
  const artifacts = bundle.customized || !mains.length ? [...bundle.artifacts] : mains;
  const short = snapshot.commit.slice(0, 7);
  const notes = [
    `${LTH_REPO} @ ${short}: ${sync.added.length} added, ${sync.updated.length} updated, ${sync.unchanged} unchanged` +
      (sync.failed.length ? `, ${sync.failed.length} refused` : ""),
    ...(sync.added.length ? [`added: ${sync.added.join(", ")}`] : []),
    ...(sync.updated.length ? [`updated (server copy replaced): ${sync.updated.join(", ")}`] : []),
    ...sync.failed.map((f) => `refused ${f.name}: ${f.reason}`),
    ...problems,
    ...skippedNote(snapshot.skipped),
  ];
  return { snapshot, sync, artifacts, notes };
}

/** One run-log line naming the upstream files left out because they sit outside the expected layout. */
function skippedNote(skipped: readonly string[]): string[] {
  if (!skipped.length) return [];
  const named = skipped.slice(0, MAX_SKIPPED_NAMED).join(", ");
  const more = skipped.length > MAX_SKIPPED_NAMED ? ", …" : "";
  return [
    `${skipped.length} file(s) not in the expected layout (artifacts/<folder>/<file>.yaml, notebooks/NN-<name>.md), ` +
      `not imported: ${named}${more}`,
  ];
}

/** The hunt job's record of the run, with the notebooks still to build. */
export function lthUpstreamRecord(prepared: LthPrepared): HuntUpstreamRecord {
  const { sync, snapshot } = prepared;
  return {
    repo: LTH_REPO,
    commit: snapshot.commit,
    added: sync.added.length,
    updated: sync.updated.length,
    unchanged: sync.unchanged,
    failed: sync.failed.map((f) => f.name),
    notebooks: { status: "building", total: snapshot.notebooks.length, created: 0, failed: [] },
  };
}

/** Build one notebook per upstream notebook file, for this hunt. One that fails does not stop the rest. */
export async function buildLthNotebooks(
  client: LthSyncClient,
  snapshot: LthSnapshot,
  huntId: string,
): Promise<HuntUpstreamRecord["notebooks"]> {
  let created = 0;
  const failed: string[] = [];
  for (const file of snapshot.notebooks) {
    try {
      const nb = parseLthNotebook(file.md);
      const res = await client.runProgram(
        lthNotebookProgram(nb, huntId, snapshot.commit),
        undefined,
        true, // passed as a file: the largest notebook is ~350 KB, past a command line's limit
        NOTEBOOK_TIMEOUT_MS,
      );
      const row = (res.rows[0] ?? {}) as { NotebookId?: unknown; Cells?: unknown };
      if (typeof row.NotebookId !== "string" || !row.NotebookId)
        throw new Error(
          res.reason || "the server created no notebook (does the API user have notebook rights?)",
        );
      if (Number(row.Cells) !== nb.cells.length)
        throw new Error(`only ${Number(row.Cells) || 0} of ${nb.cells.length} cells were written`);
      created++;
    } catch (e) {
      failed.push(`${file.file}: ${(e as Error).message}`);
    }
  }
  const total = snapshot.notebooks.length;
  return { status: created === 0 && total > 0 ? "failed" : "built", total, created, failed };
}
