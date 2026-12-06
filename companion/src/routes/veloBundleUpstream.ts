// The run-bundle route's seam for a bundle whose artifacts come from a repository (bundleUpstream.ts):
// sync before the preflight, record on the job, build the notebooks after the launch. A bundle with no
// upstream passes through untouched: its own artifact list, no record, nothing after.

import type { ArtifactBundle } from "../analysis/artifactBundleStore.js";
import type { HuntUpstreamRecord } from "../analysis/bundleUpstream.js";
import type { VeloHuntStore } from "../analysis/veloHuntStore.js";
import {
  buildLthNotebooks,
  lthUpstreamRecord,
  prepareLthRun,
} from "../integrations/velociraptor/lth/lthBundleRun.js";
import type { LthSyncClient } from "../integrations/velociraptor/lth/lthSync.js";

export interface UpstreamRun {
  artifacts: string[];
  record?: HuntUpstreamRecord;
  /** Build what follows the launch; never throws, records the outcome on the job. */
  afterLaunch(caseId: string, huntId: string): void;
}

/** Thrown when the upstream cannot be read or synced: the route answers 502 and launches nothing. */
export class UpstreamPrepareError extends Error {}

export async function prepareUpstreamRun(
  bundle: ArtifactBundle,
  client: LthSyncClient,
  deps: { veloHuntStore?: VeloHuntStore; logLine: (s: string) => void; fetchFn?: typeof fetch },
): Promise<UpstreamRun> {
  if (bundle.upstream !== "lth-linux") return { artifacts: bundle.artifacts, afterLaunch: () => {} };
  const log = (s: string) => deps.logLine(`[velociraptor] bundle "${bundle.name}": ${s}`);
  let prepared;
  try {
    prepared = await prepareLthRun(client, bundle, deps.fetchFn);
  } catch (e) {
    throw new UpstreamPrepareError(`could not import the LTH artifacts: ${(e as Error).message}`);
  }
  prepared.notes.forEach(log);
  const record = lthUpstreamRecord(prepared);
  return {
    artifacts: prepared.artifacts,
    record,
    afterLaunch: (caseId, huntId) => {
      const store = deps.veloHuntStore;
      if (!store) return; // an offline collector: no hunt, so no notebooks
      void buildLthNotebooks(client, prepared.snapshot, huntId)
        .then((notebooks) => {
          log(`hunt ${huntId}: ${notebooks.created}/${notebooks.total} notebook(s) built`);
          notebooks.failed.forEach((f) => log(`notebook not built — ${f}`));
          return store.update(caseId, huntId, (job) => ({
            ...job,
            upstream: { ...(job.upstream ?? record), notebooks },
          }));
        })
        .catch((e) => log(`hunt ${huntId}: recording the notebooks failed: ${(e as Error).message}`));
    },
  };
}
