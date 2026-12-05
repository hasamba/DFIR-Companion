/**
 * The daily sweep of temporary Velociraptor artifacts (#3334 §5). OFF BY DEFAULT.
 *
 * With DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP=1 (read at startup), the first run is 15 minutes after
 * startup and then one every 24 hours. Each run applies the same rules as the analyst's Clean up
 * button to every server set with Velociraptor: preview, then delete every eligible name (no 500 cap).
 * A set that does not resolve is skipped with a log line. Runs never overlap: a tick that finds the
 * previous run still going does nothing. Timers are unref'd, and stop() clears them at shutdown.
 */
import type { AppOptions } from "./appOptions.js";
import type { ServerSetStore } from "../integrations/serverSets/serverSetStore.js";
import type { ServerClients } from "../integrations/serverSets/types.js";
import type { TempArtifactRegistries } from "../integrations/velociraptor/tempArtifactRegistry.js";
import {
  previewCleanup,
  runCleanup,
  type CleanupAuditSinks,
} from "../integrations/velociraptor/tempArtifactCleanup.js";
import { cleanupDepsFor } from "../integrations/velociraptor/tempArtifactCleanupDeps.js";
import { autoCleanupEnabled } from "../integrations/velociraptor/tempArtifactSettings.js";
import { warnLine } from "../logging/serverLogger.js";

export const SWEEP_FIRST_DELAY_MS = 15 * 60_000;
export const SWEEP_INTERVAL_MS = 24 * 60 * 60_000;

export interface VeloTempArtifactSweepDeps {
  serverSetStore: ServerSetStore;
  serverClients: ServerClients;
  registries: TempArtifactRegistries;
  env?: NodeJS.ProcessEnv;
  sinks: CleanupAuditSinks;
}

export interface VeloTempArtifactSweep {
  /** Arms the timers when the setting is on; a no-op otherwise. */
  start(): void;
  stop(): void;
  /** One pass over every set (exported for tests). Resolves without doing anything while one runs. */
  runOnce(): Promise<void>;
}

async function sweepSet(deps: VeloTempArtifactSweepDeps, setId: string, setName: string): Promise<void> {
  const r = deps.serverClients.forSet(setId);
  if (!r.ok || !r.servers.velociraptor) {
    deps.sinks.log(
      `[velociraptor] temp-artifact sweep skipped set ${JSON.stringify(setName)}: ${r.ok ? "no Velociraptor" : r.error}`,
    );
    return;
  }
  const allSetIds = deps.serverSetStore.list().map((s) => s.id);
  const cleanup = cleanupDepsFor({
    client: r.servers.velociraptor,
    registries: deps.registries,
    setId,
    setName: r.servers.setName,
    allSetIds,
    sinks: deps.sinks,
    env: deps.env,
  });
  const { items } = await previewCleanup(cleanup);
  await runCleanup(
    cleanup,
    items.filter((i) => i.eligible).map((i) => i.name),
    "sweep",
  );
}

export function createVeloTempArtifactSweep(deps: VeloTempArtifactSweepDeps): VeloTempArtifactSweep {
  let running = false;
  let first: NodeJS.Timeout | undefined;
  let every: NodeJS.Timeout | undefined;

  async function runOnce(): Promise<void> {
    if (running) return;
    running = true;
    try {
      for (const set of deps.serverSetStore.list()) {
        if (!set.velociraptor?.apiConfigPath) continue;
        await sweepSet(deps, set.id, set.name).catch((e: unknown) =>
          deps.sinks.log(
            `[velociraptor] temp-artifact sweep of set ${JSON.stringify(set.name)} failed: ${(e as Error).message}`,
          ),
        );
      }
    } finally {
      running = false;
    }
  }

  return {
    runOnce,
    start() {
      if (first || every || !autoCleanupEnabled(deps.env)) return;
      first = setTimeout(() => {
        first = undefined;
        void runOnce();
        every = setInterval(() => void runOnce(), SWEEP_INTERVAL_MS);
        every.unref?.();
      }, SWEEP_FIRST_DELAY_MS);
      first.unref?.();
    },
    stop() {
      if (first) clearTimeout(first);
      if (every) clearInterval(every);
      first = every = undefined;
    },
  };
}

/** The app's sweep, started now when the setting is on and the registries are wired (startServer). */
export function startVeloTempArtifactSweep(options: AppOptions): VeloTempArtifactSweep | undefined {
  const { serverSetStore, serverClients, veloTempArtifacts } = options;
  if (!serverSetStore || !serverClients || !veloTempArtifacts) return undefined;
  const store = options.teamAuth?.store;
  const sinks: CleanupAuditSinks = {
    log: warnLine,
    ...(store
      ? {
          addAudit: (action, target, detail) =>
            void store.addAudit(undefined, action, target, undefined, detail),
        }
      : {}),
  };
  const sweep = createVeloTempArtifactSweep({
    serverSetStore,
    serverClients,
    registries: veloTempArtifacts,
    sinks,
  });
  sweep.start();
  return sweep;
}
