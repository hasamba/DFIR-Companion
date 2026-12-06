/**
 * Driving one offline-collector build to its end (#3336): poll the server flow, and when it finished,
 * verify the program and write the build's records. Nothing of the program is kept on disk.
 *
 * READY MEANS VERIFIED AND RECORDED. When the flow finishes, the build turns "finalizing" with the
 * name, path, size and SHA-256 of the server's Repacked result. Finalization then streams that exact
 * upload (the same 2 MiB chunk read a download uses), hashes it, and compares size and SHA-256 with
 * the Repacked values; a mismatch fails the build. Only then, under the case state lock with the case
 * re-checked (runUnfrozenExclusive), are the activity entry and the custody record written
 * (veloCollectorRecords.ts), and only when both are durable is the build stored "ready". A failure to
 * write either fails the build with the reason — never silently ready. A case closed meanwhile fails
 * it "case closed", recording nothing. A build the analyst cancelled while it was building stays
 * cancelled: every state change re-checks the state inside the store's update.
 *
 * RESUMABLE. "finalizing" survives a restart (a "building" build does not: its poller is gone, and it
 * reads as interrupted). The next status read resumes it (resumeFinalizing), and the records are
 * written at most once per build id, so running finalization twice never duplicates them.
 */
import { createHash } from "node:crypto";
import type { RouteContext } from "./context.js";
import {
  isBuildActive,
  markBuildActive,
  markBuildInactive,
  type CollectorBuild,
  type CollectorBuildStore,
} from "../analysis/collectorBuildStore.js";
import { CaseFrozenWhileWaitingError, runUnfrozenExclusive } from "./importCaseGuard.js";
import {
  collectorFlowState,
  locateCollectorUpload,
  readCollectorUpload,
  type CollectorVelo,
} from "../integrations/velociraptor/collectorServer.js";
import { BuildRecordError, writeBuildRecords } from "./veloCollectorRecords.js";
import {
  assertPackageName,
  locatePackageProgram,
  PROGRAM_MISMATCH_ERROR,
  relaunchAsGeneric,
  verifyProgram,
} from "./veloCollectorPackage.js";
import { isTooLargeToEmbed } from "../integrations/velociraptor/collectorProgram.js";
import { isSameServer, SERVER_CHANGED_ERROR } from "../integrations/velociraptor/collectorServerIdentity.js";

export { buildPlatformText, buildRecordText } from "./veloCollectorRecords.js";

/** Poll interval and the server-side build deadline (separate from the collector's own opt_timeout). */
export const collectorJobTiming = { pollMs: 3000, buildTimeoutMs: 20 * 60_000 };

const delay = (ms: number) => new Promise<void>((r) => setTimeout(r, ms).unref?.());

export const CASE_CLOSED_ERROR = "Case closed while the collector was building; nothing was recorded";
export const VERIFY_MISMATCH_ERROR =
  "The collector the server built does not match the server's own record of it (size or SHA-256); nothing was recorded";

export interface CollectorJobDeps {
  ctx: RouteContext;
  builds: CollectorBuildStore;
  velo: () => CollectorVelo | undefined; // the build's own server set, resolved per poll
  /** #3377: the Generic launch for ONE rebuild after a too-large-to-embed refusal (in memory only). */
  fallbackEnv?: Readonly<Record<string, string>>;
}

const live = (b: CollectorBuild): boolean => b.state === "building" || b.state === "finalizing";

async function fail(deps: CollectorJobDeps, caseId: string, buildId: string, error: string): Promise<void> {
  await deps.builds.update(caseId, buildId, (cur) =>
    live(cur) ? { ...cur, state: "failed", error, finishedAt: new Date().toISOString() } : null,
  );
}

/** Building → finalizing, with the program's identity from the server's Repacked result. */
async function enterFinalizing(
  deps: CollectorJobDeps,
  velo: CollectorVelo,
  caseId: string,
  cur: CollectorBuild,
): Promise<CollectorBuild | null> {
  const up = await locateCollectorUpload(velo, String(cur.flowId));
  if (cur.kind === "package") assertPackageName(up.fileName);
  // A package runs with the server's stock program, verified and recorded with it (#3377).
  const program = cur.kind === "package" ? await locatePackageProgram(velo, cur) : undefined;
  const next = await deps.builds.update(caseId, cur.buildId, (b) =>
    b.state === "building" && b.flowId === cur.flowId
      ? {
          ...b,
          state: "finalizing",
          fileName: up.fileName,
          uploadPath: up.path,
          size: up.size,
          sha256: up.sha256,
          ...(program ? { program } : {}),
          finishedAt: new Date().toISOString(),
        }
      : null,
  );
  return next?.state === "finalizing" ? next : null;
}

/** Stream the exact upload the record names and check its size and SHA-256 against the record. */
async function verifyUpload(velo: CollectorVelo, b: CollectorBuild): Promise<boolean> {
  const hash = createHash("sha256");
  const size = await readCollectorUpload(
    velo,
    String(b.flowId),
    { path: String(b.uploadPath), size: Number(b.size) },
    (chunk) => void hash.update(chunk),
  );
  return size === b.size && hash.digest("hex") === b.sha256;
}

/** Under the case lock: write the records (once each), then — only then — store "ready". */
async function recordAndPublish(deps: CollectorJobDeps, caseId: string, buildId: string): Promise<void> {
  await runUnfrozenExclusive(
    deps.ctx,
    caseId,
    async () => {
      const cur = await deps.builds.get(caseId, buildId);
      if (!cur || cur.state !== "finalizing") return;
      await writeBuildRecords(deps.ctx, caseId, cur);
      await deps.builds.update(caseId, buildId, (b) =>
        b.state === "finalizing" && b.sha256 === cur.sha256 ? { ...b, state: "ready", recorded: true } : null,
      );
    },
    "recording a collector build",
  );
}

/** Finish a build whose server flow completed (or resume one left finalizing); never throws. */
export async function finalizeBuild(deps: CollectorJobDeps, caseId: string, buildId: string): Promise<void> {
  try {
    let cur = await deps.builds.get(caseId, buildId);
    if (!cur || !live(cur) || !cur.flowId) return;
    const velo = deps.velo();
    if (!velo) return await fail(deps, caseId, buildId, "Velociraptor is no longer configured for this case");
    if (!(await isSameServer(velo, cur.serverIdentity)))
      return await fail(deps, caseId, buildId, SERVER_CHANGED_ERROR);
    if (cur.state === "building") cur = await enterFinalizing(deps, velo, caseId, cur);
    if (!cur) return;
    if (!(await verifyUpload(velo, cur))) return await fail(deps, caseId, buildId, VERIFY_MISMATCH_ERROR);
    if (cur.program && !(await verifyProgram(velo, cur.program)))
      return await fail(deps, caseId, buildId, PROGRAM_MISMATCH_ERROR);
    await recordAndPublish(deps, caseId, buildId);
  } catch (e) {
    const reason =
      e instanceof CaseFrozenWhileWaitingError
        ? CASE_CLOSED_ERROR
        : e instanceof BuildRecordError
          ? `${e.message}; the collector was not marked ready`
          : (e as Error).message;
    await fail(deps, caseId, buildId, reason).catch(() => {});
  }
}

/**
 * Resume every build of the case left "finalizing" with no process driving it (a restart). Called
 * from the status routes; the build is marked active first, so two reads never run it twice.
 */
export function resumeFinalizing(
  deps: Omit<CollectorJobDeps, "velo">,
  velo: (b: CollectorBuild) => CollectorVelo | undefined,
  caseId: string,
  builds: readonly CollectorBuild[],
): void {
  for (const b of builds) {
    if (b.state !== "finalizing" || isBuildActive(b.buildId)) continue;
    markBuildActive(b.buildId);
    void finalizeBuild({ ...deps, velo: () => velo(b) }, caseId, b.buildId).finally(() =>
      markBuildInactive(b.buildId),
    );
  }
}

/**
 * Poll the build's flow until it finishes, fails, is cancelled here, or runs past the build deadline.
 * Never throws: every outcome lands on the build record.
 */
export async function driveBuild(deps: CollectorJobDeps, caseId: string, buildId: string): Promise<void> {
  let deadline = Date.now() + collectorJobTiming.buildTimeoutMs;
  let fallback = deps.fallbackEnv; // used at most once
  try {
    for (;;) {
      await delay(collectorJobTiming.pollMs);
      const cur = await deps.builds.get(caseId, buildId);
      if (!cur || cur.state !== "building" || !cur.flowId) return;
      const velo = deps.velo();
      if (!velo)
        return await fail(deps, caseId, buildId, "Velociraptor is no longer configured for this case");
      if (!(await isSameServer(velo, cur.serverIdentity)))
        return await fail(deps, caseId, buildId, SERVER_CHANGED_ERROR);
      const st = await collectorFlowState(velo, cur.flowId).catch(() => ({ state: "", error: "" }));
      if (st.state === "FINISHED") return await finalizeBuild(deps, caseId, buildId);
      if (st.state === "ERROR" && fallback && isTooLargeToEmbed(st.error)) {
        const env = fallback;
        fallback = undefined;
        if (!(await relaunchAsGeneric(deps, velo, caseId, cur, env, st.error))) return;
        deadline = Date.now() + collectorJobTiming.buildTimeoutMs; // the rebuild gets its own deadline
        continue;
      }
      if (st.state === "ERROR")
        return await fail(
          deps,
          caseId,
          buildId,
          `The server failed to build the collector: ${st.error || "no reason given"}`,
        );
      if (Date.now() > deadline)
        return await fail(deps, caseId, buildId, "The server did not finish building the collector in time");
    }
  } catch (e) {
    await fail(deps, caseId, buildId, (e as Error).message).catch(() => {});
  } finally {
    markBuildInactive(buildId);
  }
}
