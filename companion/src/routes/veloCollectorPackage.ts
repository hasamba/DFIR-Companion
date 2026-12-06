/**
 * The Generic-collector half of a build (#3377): the one automatic rebuild when the server refuses a
 * one-file collector as too large to embed, the stock Velociraptor program a package runs with, and
 * the run command the card shows.
 *
 * ONE REBUILD, SAME BUILD. The rebuild sends the first launch's parameters with only OS changed to
 * Generic — same artifacts, parameters, encryption, password and file-name template (so the -c<id>
 * suffix still links the returned zip to this build). The build is marked "package" BEFORE the second
 * flow is launched, inside the store's update with a state check, so it can only happen once; the new
 * flow id is then swapped in the same way, and a build cancelled in between has the new flow cancelled.
 *
 * BOTH FILES VERIFIED. A package build on Windows/Linux reads ready only when the package AND the
 * program have been streamed and match the server's own size and SHA-256 (the program's from its tool
 * inventory). macOS has no program on the server (see collectorProgram.ts): its card names the
 * official release to use instead, and says the companion has neither verified nor recorded it.
 */
import { createHash } from "node:crypto";
import type {
  CollectorBuild,
  CollectorBuildProgram,
  CollectorBuildStore,
} from "../analysis/collectorBuildStore.js";
import type { RouteContext } from "./context.js";
import {
  cancelCollectorFlow,
  launchCollectorFlow,
  type CollectorVelo,
} from "../integrations/velociraptor/collectorServer.js";
import {
  GENERIC_COLLECTOR_OS,
  isSafeFileName,
  locateProgram,
  macProgramName,
  programToolFor,
  readProgram,
  runCommandFor,
  type RunCommand,
} from "../integrations/velociraptor/collectorProgram.js";
import { CollectorServerError } from "../integrations/velociraptor/collectorSpec.js";

export const PROGRAM_MISMATCH_ERROR =
  "The Velociraptor program on the server does not match the server's own record of it (size or SHA-256); nothing was recorded";

const now = () => new Date().toISOString();

interface PackageDeps {
  ctx: RouteContext;
  builds: CollectorBuildStore;
}

/**
 * Launch the one Generic rebuild of a build whose one-file collector was refused. True when the new
 * flow now drives the build; false when the build ended instead (cancelled meanwhile, or the launch
 * failed — then the build is failed with the reason).
 */
export async function relaunchAsGeneric(
  deps: PackageDeps,
  velo: CollectorVelo,
  caseId: string,
  cur: CollectorBuild,
  env: Readonly<Record<string, string>>,
  refusal: string,
): Promise<boolean> {
  const marked = await deps.builds.update(caseId, cur.buildId, (b) =>
    b.state === "building" && b.kind !== "package" && b.flowId === cur.flowId
      ? { ...b, kind: "package", collectorOs: GENERIC_COLLECTOR_OS, fallbackReason: refusal }
      : null,
  );
  if (marked?.state !== "building" || marked.kind !== "package" || marked.flowId !== cur.flowId) return false;
  let flowId: string;
  try {
    flowId = await launchCollectorFlow(velo, { ...env, OS: GENERIC_COLLECTOR_OS });
  } catch (e) {
    await deps.builds.update(caseId, cur.buildId, (b) =>
      b.state === "building"
        ? {
            ...b,
            state: "failed",
            error: `The server failed to build the collector: ${refusal}; the Generic rebuild could not be launched: ${(e as Error).message}`,
            finishedAt: now(),
          }
        : null,
    );
    return false;
  }
  const swapped = await deps.builds.update(caseId, cur.buildId, (b) =>
    b.state === "building" ? { ...b, flowId } : null,
  );
  if (swapped?.state === "building" && swapped.flowId === flowId) {
    deps.ctx.serverLogger.info(
      `[velociraptor] collector build ${cur.buildId} was too large to embed; rebuilding as a Generic package`,
    );
    return true;
  }
  await cancelCollectorFlow(velo, flowId).catch(() => {}); // cancelled while the rebuild launched
  return false;
}

/** The stock program a package build runs with; undefined on macOS (the server holds none). */
export async function locatePackageProgram(
  velo: CollectorVelo,
  b: CollectorBuild,
): Promise<CollectorBuildProgram | undefined> {
  const tool = programToolFor(b.os, b.arch);
  return tool ? locateProgram(velo, tool) : undefined;
}

/** A package's name goes into the run command: anything but a plain file name fails the build. */
export function assertPackageName(fileName: string): void {
  if (!isSafeFileName(fileName))
    throw new CollectorServerError("The server's collector package has an unexpected file name");
}

/** Stream the program and compare it with the inventory's size and SHA-256. */
export async function verifyProgram(velo: CollectorVelo, p: CollectorBuildProgram): Promise<boolean> {
  const hash = createHash("sha256");
  const size = await readProgram(velo, p, (chunk) => void hash.update(chunk));
  return size === p.size && hash.digest("hex") === p.sha256;
}

/** The card's run command for a ready package build, with the downloaded file names. */
export function packageRunView(b: CollectorBuild): RunCommand | undefined {
  if (b.kind !== "package" || b.state !== "ready" || !b.fileName) return undefined;
  if (b.program) return runCommandFor(b.os, b.program.fileName, b.fileName);
  const program = macProgramName(b.arch);
  const run = runCommandFor(b.os, program, b.fileName);
  return {
    command: run.command,
    note:
      `This Velociraptor server has no macOS Velociraptor program to offer: download the macOS release ` +
      `for this Mac (${b.arch === "amd64" ? "Intel, darwin-amd64" : "Apple Silicon, darwin-arm64"}) matching ` +
      `the server's version from https://github.com/Velocidex/velociraptor/releases and save it as ${program}. ` +
      `DFIR Companion has not verified or recorded this program (only the package is in the chain of custody): ` +
      `check its SHA-256 against the release's published checksum before you run it. Then: ${run.note}`,
  };
}
