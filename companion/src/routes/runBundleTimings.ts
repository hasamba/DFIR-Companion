// A bundle run's three timings, moved verbatim out of the run-bundle route (routes/velociraptor.ts).

import type { ArtifactBundle } from "../analysis/artifactBundleStore.js";
import { normalizeHuntExpirySeconds } from "../integrations/velociraptor/velociraptorApi.js";

export interface RunBundleTimings {
  waitMinutes: number;
  timeoutSeconds: number | undefined;
  expirySeconds: number;
}

export function runBundleTimings(
  bundle: Pick<ArtifactBundle, "defaultWaitMinutes" | "timeoutSeconds" | "expirySeconds">,
  body: { waitMinutes?: unknown; timeoutSeconds?: unknown; expirySeconds?: unknown } | undefined,
): RunBundleTimings {
  // Collect delay: run override > DFIR_VELO_HUNT_WAIT_MIN > bundle default > 10; clamped 1..1440.
  const fallback = Number(process.env.DFIR_VELO_HUNT_WAIT_MIN) || bundle.defaultWaitMinutes || 10;
  const reqWait = Number(body?.waitMinutes);
  const waitMinutes = Math.min(
    1440,
    Math.max(1, Number.isFinite(reqWait) && reqWait > 0 ? reqWait : fallback),
  );
  // Per-collection timeout (seconds): run override > bundle default > Velociraptor's own default (600s).
  const reqTimeout = Number(body?.timeoutSeconds);
  const rawTimeout = Number.isFinite(reqTimeout) && reqTimeout > 0 ? reqTimeout : bundle.timeoutSeconds;
  const timeoutSeconds =
    typeof rawTimeout === "number" && rawTimeout > 0
      ? Math.min(86_400, Math.max(60, Math.floor(rawTimeout)))
      : undefined;
  // Relative hunt expiry (seconds): run override > bundle default > the one-hour default.
  const expirySeconds = normalizeHuntExpirySeconds(
    Number(body?.expirySeconds) > 0 ? body?.expirySeconds : bundle.expirySeconds,
  );
  return { waitMinutes, timeoutSeconds, expirySeconds };
}
