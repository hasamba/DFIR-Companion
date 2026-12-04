/**
 * Driving one offline-collector build to its end (#3336): poll the server flow, and when it finished,
 * take the program's name, size and SHA-256 from the server's Repacked result, then write the
 * build's records. Nothing of the program is read or kept on the companion's disk at build time.
 *
 * RECORDS ARE WRITTEN ONCE, AND ONLY FOR A LIVE CASE. Finalization runs under the case state lock and
 * re-checks the case there (runUnfrozenExclusive): a case closed while the server was building marks
 * the build "failed: case closed" and writes no activity entry and no custody record. A build the
 * analyst cancelled meanwhile stays cancelled — the "still building?" check is inside the same update.
 * `recorded` makes a second finalization a no-op.
 */
import type { RouteContext } from "./context.js";
import { logActivity } from "../analysis/activityLog.js";
import { SENT_PATH_PREFIX } from "../analysis/custody.js";
import { bundleOsLabel } from "../analysis/bundleOs.js";
import {
  markBuildInactive,
  type CollectorBuild,
  type CollectorBuildStore,
} from "../analysis/collectorBuildStore.js";
import { CaseFrozenWhileWaitingError, runUnfrozenExclusive } from "./importCaseGuard.js";
import {
  collectorFlowState,
  locateCollectorUpload,
  type CollectorVelo,
} from "../integrations/velociraptor/collectorServer.js";
import { collectorArchChoices } from "../integrations/velociraptor/collectorSpec.js";

/** Poll interval and the server-side build deadline (separate from the collector's own opt_timeout). */
export const collectorJobTiming = { pollMs: 3000, buildTimeoutMs: 20 * 60_000 };

const delay = (ms: number) => new Promise<void>((r) => setTimeout(r, ms).unref?.());

export const CASE_CLOSED_ERROR = "Case closed while the collector was building; nothing was recorded";

export interface CollectorJobDeps {
  ctx: RouteContext;
  builds: CollectorBuildStore;
  velo: () => CollectorVelo | undefined; // the build's own server set, resolved per poll
}

/** "Windows 64-bit", "macOS Apple Silicon", "Linux 64-bit". */
export function buildPlatformText(b: Pick<CollectorBuild, "os" | "arch">): string {
  const label = collectorArchChoices(b.os).find((a) => a.arch === b.arch)?.label ?? b.arch;
  return `${bundleOsLabel(b.os)} ${label}`;
}

function windowText(b: CollectorBuild): string {
  return b.timeScope ? `${b.timeScope.start} → ${b.timeScope.end ?? "(open)"}` : "all time";
}

/** The activity / custody description of a finished build. Never the password — only its mode. */
export function buildRecordText(b: CollectorBuild): string {
  return (
    `offline collector "${b.fileName}" from bundle "${b.bundleName}" (${b.bundleId}): ` +
    `${buildPlatformText(b)}, ${b.artifacts.length} artifact(s) [${b.artifacts.join(", ")}], ` +
    `window ${windowText(b)}, encryption ${b.encryption}, output ${b.outputFileTemplate}.zip, ` +
    `${b.size} bytes, SHA-256 ${b.sha256}, built by ${b.createdBy}`
  );
}

async function fail(deps: CollectorJobDeps, caseId: string, buildId: string, error: string): Promise<void> {
  await deps.builds.update(caseId, buildId, (cur) =>
    cur.state === "building"
      ? { ...cur, state: "failed", error, finishedAt: new Date().toISOString() }
      : null,
  );
}

/**
 * The collector's name, path, size and SHA-256 as the server's Repacked result reports them
 * (lab-verified to match the program's bytes). Nothing is read here: every download re-reads the
 * program and checks it against these before serving it.
 */
async function hashCollector(
  velo: CollectorVelo,
  flowId: string,
): Promise<{ fileName: string; uploadPath: string; size: number; sha256: string }> {
  const upload = await locateCollectorUpload(velo, flowId);
  return { fileName: upload.fileName, uploadPath: upload.path, size: upload.size, sha256: upload.sha256 };
}

async function writeRecords(deps: CollectorJobDeps, caseId: string, b: CollectorBuild): Promise<void> {
  const { options } = deps.ctx;
  const text = buildRecordText(b);
  await logActivity(options.activityLogStore, options.onActivity, caseId, {
    category: "hunt",
    action: "collector-build",
    detail: `built ${text}`,
  });
  await options.custodyStore?.record(caseId, {
    artifactPath: `${SENT_PATH_PREFIX}velociraptor-collector/${b.fileName}@${String(b.sha256).slice(0, 12)}`,
    sha256: String(b.sha256),
    bytes: b.size,
    collectedBy: b.createdBy,
    collectedAt: b.finishedAt ?? new Date().toISOString(),
    source: `Velociraptor ${text}`,
    trigger: "collector-build",
    caseId,
    event: "transferred",
  });
}

/** Finish a build whose server flow completed: hash, then (case still open) mark ready + record. */
export async function finalizeBuild(deps: CollectorJobDeps, caseId: string, buildId: string): Promise<void> {
  const velo = deps.velo();
  const cur = await deps.builds.get(caseId, buildId);
  if (!velo || !cur || cur.state !== "building" || !cur.flowId) return;
  let hashed;
  try {
    hashed = await hashCollector(velo, cur.flowId);
  } catch (e) {
    await fail(deps, caseId, buildId, (e as Error).message);
    return;
  }
  try {
    await runUnfrozenExclusive(
      deps.ctx,
      caseId,
      async () => {
        const ready = await deps.builds.update(caseId, buildId, (b) =>
          b.state === "building" && !b.recorded
            ? { ...b, ...hashed, state: "ready", recorded: true, finishedAt: new Date().toISOString() }
            : null,
        );
        if (ready && ready.state === "ready" && ready.sha256 === hashed.sha256 && ready.recorded)
          await writeRecords(deps, caseId, ready);
      },
      "recording a collector build",
    );
  } catch (e) {
    if (e instanceof CaseFrozenWhileWaitingError) await fail(deps, caseId, buildId, CASE_CLOSED_ERROR);
    else throw e;
  }
}

/**
 * Poll the build's flow until it finishes, fails, is cancelled here, or runs past the build deadline.
 * Never throws: every outcome lands on the build record.
 */
export async function driveBuild(deps: CollectorJobDeps, caseId: string, buildId: string): Promise<void> {
  const deadline = Date.now() + collectorJobTiming.buildTimeoutMs;
  try {
    for (;;) {
      await delay(collectorJobTiming.pollMs);
      const cur = await deps.builds.get(caseId, buildId);
      if (!cur || cur.state !== "building" || !cur.flowId) return;
      const velo = deps.velo();
      if (!velo) return fail(deps, caseId, buildId, "Velociraptor is no longer configured for this case");
      const st = await collectorFlowState(velo, cur.flowId).catch(() => ({ state: "", error: "" }));
      if (st.state === "FINISHED") return await finalizeBuild(deps, caseId, buildId);
      if (st.state === "ERROR")
        return fail(
          deps,
          caseId,
          buildId,
          `The server failed to build the collector: ${st.error || "no reason given"}`,
        );
      if (Date.now() > deadline)
        return fail(deps, caseId, buildId, "The server did not finish building the collector in time");
    }
  } catch (e) {
    await fail(deps, caseId, buildId, (e as Error).message).catch(() => {});
  } finally {
    markBuildInactive(buildId);
  }
}
