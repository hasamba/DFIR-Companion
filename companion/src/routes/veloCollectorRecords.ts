/**
 * The two records a finished offline-collector build leaves in its case (#3336): one activity entry
 * and one custody record ("transferred": the collector program, sent out, never stored here).
 *
 * ONCE PER BUILD ID. Finalization can run again for the same build — a restart resumes a
 * "finalizing" build (veloCollectorJob.ts) — so each record is looked up before it is written: the
 * activity entry by its target (the build id), the custody record by its artifact path, which carries
 * the build id. A write that fails THROWS (never the best-effort logActivity): a build must not read
 * ready without its records.
 */
import type { RouteContext } from "./context.js";
import { SENT_PATH_PREFIX } from "../analysis/custody.js";
import { bundleOsLabel } from "../analysis/bundleOs.js";
import {
  COLLECTOR_BUILD_TARGET as BUILD_TARGET,
  type CollectorBuild,
} from "../analysis/collectorBuildStore.js";
import { collectorArchChoices } from "../integrations/velociraptor/collectorSpec.js";

export const BUILD_ACTIVITY_ACTION = "collector-build";

/** "Windows 64-bit", "macOS Apple Silicon", "Linux 64-bit". */
export function buildPlatformText(b: Pick<CollectorBuild, "os" | "arch">): string {
  const label = collectorArchChoices(b.os).find((a) => a.arch === b.arch)?.label ?? b.arch;
  return `${bundleOsLabel(b.os)} ${label}`;
}

function windowText(b: CollectorBuild): string {
  return b.timeScope ? `${b.timeScope.start} → ${b.timeScope.end ?? "(open)"}` : "all time";
}

/** How a package build is run (#3377): with which stock program, and why it is a package at all. */
function packageText(b: CollectorBuild): string {
  if (b.kind !== "package") return "";
  const why = b.fallbackReason
    ? ` (rebuilt after the server refused a one-file collector: ${b.fallbackReason})`
    : "";
  const p = b.program;
  const run = p
    ? `run with the server's Velociraptor program "${p.fileName}" (${p.size} bytes, SHA-256 ${p.sha256})`
    : "run with the official macOS Velociraptor program";
  return `, Generic collector package${why}, ${run}`;
}

/** The activity / custody description of a finished build. Never the password — only its mode. */
export function buildRecordText(b: CollectorBuild): string {
  return (
    `offline collector "${b.fileName}" (build ${b.buildId}) from bundle "${b.bundleName}" (${b.bundleId}): ` +
    `${buildPlatformText(b)}, ${b.artifacts.length} artifact(s) [${b.artifacts.join(", ")}], ` +
    `window ${windowText(b)}, encryption ${b.encryption}, output ${b.outputFileTemplate}.zip, ` +
    `${b.size} bytes, SHA-256 ${b.sha256}${packageText(b)}, built by ${b.createdBy}`
  );
}

/** The custody path of a build's program: unique per build, so it is also the record's key. */
export function buildCustodyPath(b: Pick<CollectorBuild, "buildId" | "fileName" | "sha256">): string {
  return `${SENT_PATH_PREFIX}velociraptor-collector/${b.buildId}/${b.fileName}@${String(b.sha256).slice(0, 12)}`;
}

export class BuildRecordError extends Error {}

async function recordActivity(ctx: RouteContext, caseId: string, b: CollectorBuild): Promise<void> {
  const store = ctx.options.activityLogStore;
  if (!store) return;
  try {
    const existing = await store.load(caseId, { category: "hunt" });
    if (existing.some((e) => e.action === BUILD_ACTIVITY_ACTION && e.targetId === b.buildId)) return;
    await store.add(caseId, {
      category: "hunt",
      action: BUILD_ACTIVITY_ACTION,
      targetType: BUILD_TARGET,
      targetId: b.buildId,
      detail: `built ${buildRecordText(b)}`,
    });
  } catch (e) {
    throw new BuildRecordError(`Could not write the case's activity log: ${(e as Error).message}`);
  }
  try {
    ctx.options.onActivity?.(caseId);
  } catch {
    // a failed live-refresh notification does not undo the durable append
  }
}

async function recordCustody(ctx: RouteContext, caseId: string, b: CollectorBuild): Promise<void> {
  await recordCustodyFile(ctx, caseId, b, {
    fileName: String(b.fileName),
    sha256: String(b.sha256),
    size: Number(b.size),
    source: `Velociraptor ${buildRecordText(b)}`,
  });
  // A package build sends out TWO files: the package and the stock program it runs with (#3377).
  const p = b.program;
  if (p)
    await recordCustodyFile(ctx, caseId, b, {
      fileName: p.fileName,
      sha256: p.sha256,
      size: p.size,
      source:
        `Velociraptor program "${p.fileName}" (inventory tool ${p.tool}${p.version ? ` ${p.version}` : ""}) ` +
        `from the server's tool inventory, to run offline collector package "${b.fileName}" (build ${b.buildId})`,
    });
}

async function recordCustodyFile(
  ctx: RouteContext,
  caseId: string,
  b: CollectorBuild,
  file: { fileName: string; sha256: string; size: number; source: string },
): Promise<void> {
  const store = ctx.options.custodyStore;
  if (!store) return;
  const artifactPath = buildCustodyPath({ buildId: b.buildId, fileName: file.fileName, sha256: file.sha256 });
  try {
    if ((await store.load(caseId)).some((r) => r.artifactPath === artifactPath)) return;
    await store.record(caseId, {
      artifactPath,
      sha256: file.sha256,
      bytes: file.size,
      collectedBy: b.createdBy,
      collectedAt: b.finishedAt ?? new Date().toISOString(),
      source: file.source,
      trigger: BUILD_TARGET,
      caseId,
      event: "transferred",
    });
  } catch (e) {
    throw new BuildRecordError(`Could not write the case's chain of custody: ${(e as Error).message}`);
  }
}

/** Write both records (each at most once per build). Throws BuildRecordError when either fails. */
export async function writeBuildRecords(ctx: RouteContext, caseId: string, b: CollectorBuild): Promise<void> {
  await recordActivity(ctx, caseId, b);
  await recordCustody(ctx, caseId, b);
}
