/**
 * Starting an offline-collector build from a bundle (#3336): everything that can be refused is
 * refused HERE, before a record exists — a bundle with no OS, a CPU type the OS does not have, a
 * missing analyst password, a bad time window, and a server whose Server.Utils.CreateCollector
 * differs from the one the companion builds for. Only a launched flow gets a build record, so a
 * refused build leaves no record, no activity entry and no custody record.
 */
import { veloServerIdentity } from "../integrations/velociraptor/collectorServerIdentity.js";
import { randomBytes, randomUUID } from "node:crypto";
import type { Request } from "express";
import type { VeloTarget } from "./veloServers.js";
import { requestAuthentication } from "../auth/types.js";
import type { ArtifactBundle } from "../analysis/artifactBundleStore.js";
import { scopeBundleToOs } from "../analysis/bundleOs.js";
import { resolveCollectorSettings, type CollectorEncryption } from "../analysis/bundleCollectorSettings.js";
import { buildTimeScopePlan, resolveTimeScope } from "../analysis/veloTimeScope.js";
import {
  markBuildActive,
  type CollectorArch,
  type CollectorBuild,
  type CollectorBuildStore,
} from "../analysis/collectorBuildStore.js";
import { preflightBundleArtifacts } from "../integrations/velociraptor/bundlePreflight.js";
import {
  buildCollectorEnv,
  buildIdSuffix,
  CollectorServerError,
  checkAgainstDefinition,
  generateCollectorPassword,
  type CollectorDefinitionParam,
} from "../integrations/velociraptor/collectorSpec.js";
import { GENERIC_COLLECTOR_OS, initialCollectorOs } from "../integrations/velociraptor/collectorProgram.js";
import {
  launchCollectorFlow,
  readCollectorDefinition,
  veloTransportFailure,
} from "../integrations/velociraptor/collectorServer.js";

/** A refusal of the analyst's request: the route answers its status with the message. */
export class CollectorRequestError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "CollectorRequestError";
  }
}

/** A confirmed transport failure becomes the analyst's "could not be reached" (502); anything else passes. */
function rethrowUnreachable(e: unknown): never {
  const unreachable = veloTransportFailure(e);
  throw unreachable ? new CollectorServerError(unreachable) : e;
}

export const NO_OS_REASON = "Set this bundle's OS in Settings → Velociraptor";
const MAX_PASSWORD = 256;

export function analystPassword(raw: unknown): string {
  const pw = typeof raw === "string" ? raw : "";
  if (!pw)
    throw new CollectorRequestError(400, "My own password was chosen for this collector: enter the password");
  if (pw.length > MAX_PASSWORD)
    throw new CollectorRequestError(400, `The password is too long (max ${MAX_PASSWORD} characters)`);
  return pw;
}

const ENCRYPTION_MODES: readonly CollectorEncryption[] = ["auto", "analyst", "none"];

/** The build's password mode: the form's choice when sent, else the bundle's (#3378). */
export function buildEncryption(
  raw: unknown,
  bundle: { encryption: CollectorEncryption },
): CollectorEncryption {
  if (raw === undefined || raw === null || raw === "") return bundle.encryption;
  if (!ENCRYPTION_MODES.includes(raw as CollectorEncryption))
    throw new CollectorRequestError(400, "Unknown password choice: use auto, analyst or none");
  return raw as CollectorEncryption;
}

export function resolveWindow(raw: unknown) {
  try {
    return resolveTimeScope(raw as Parameters<typeof resolveTimeScope>[0]);
  } catch (e) {
    throw new CollectorRequestError(400, (e as Error).message);
  }
}

export interface StartedBuild {
  build: CollectorBuild;
  password?: string; // the AUTO password, returned once in the POST response — never again
  unknownArtifacts: string[];
  /**
   * #3377: the same launch as a Generic collector, for ONE rebuild if the server refuses the
   * one-file collector as too large. In memory only — it holds the password, analyst-typed included.
   */
  fallbackEnv?: Readonly<Record<string, string>>;
}

/** The launch with only OS changed to Generic, when the server's definition accepts that OS. */
function genericFallback(
  def: ReadonlyMap<string, CollectorDefinitionParam>,
  env: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> | undefined {
  const generic = { ...env, OS: GENERIC_COLLECTOR_OS };
  try {
    checkAgainstDefinition(def, generic);
    return generic;
  } catch {
    return undefined; // a server without the Generic OS keeps the original refusal
  }
}

/**
 * Validate, check against the server, launch the CreateCollector flow and record the build. Throws
 * CollectorRequestError (analyst input), CollectorServerError (the server) or a plain Error (I/O).
 */
export async function startCollectorBuild(
  builds: CollectorBuildStore,
  req: Request,
  caseId: string,
  stored: ArtifactBundle | null,
  vc: VeloTarget,
): Promise<StartedBuild> {
  const bundle = scopeBundleToOs(stored);
  if (!bundle) throw new CollectorRequestError(404, "bundle not found");
  if (!bundle.os) throw new CollectorRequestError(400, NO_OS_REASON);
  const arch = String(req.body?.arch ?? "");
  // #3377: macOS always builds Velociraptor's Generic collector; Windows/Linux start embedded.
  const collectorOs = initialCollectorOs(bundle.os, arch);
  if (!collectorOs) throw new CollectorRequestError(400, `"${arch}" is not a CPU type for this bundle's OS`);
  // #3378: the form's password choice applies to THIS build only; the bundle's mode stays the default.
  const bundleSettings = resolveCollectorSettings(bundle.collector);
  const settings = { ...bundleSettings, encryption: buildEncryption(req.body?.encryption, bundleSettings) };
  const password =
    settings.encryption === "analyst"
      ? analystPassword(req.body?.password)
      : settings.encryption === "auto"
        ? generateCollectorPassword(randomBytes)
        : undefined;
  const timeScope = resolveWindow(req.body?.timeScope);

  const velo = vc.client;
  // The definition FIRST (#3376): a down server fails here, after one query, and the read is reused
  // for the parameter check below. The pre-flight then stops on a confirmed transport failure too.
  const def = await readCollectorDefinition(velo).catch(rethrowUnreachable);
  const pre = await preflightBundleArtifacts(
    bundle.artifacts,
    () => velo.listClientArtifacts("client", { refresh: true }),
    () => velo.listToolInventory(),
    { abortOn: (e) => veloTransportFailure(e) !== undefined },
  ).catch(rethrowUnreachable);
  if (pre.error) throw new CollectorRequestError(400, pre.error);
  if (!pre.artifacts.length)
    throw new CollectorRequestError(400, "none of this bundle's artifacts is on the server");
  const params = timeScope
    ? buildTimeScopePlan({
        artifacts: pre.artifacts,
        definitions: pre.definitions,
        scope: timeScope,
        corrections: bundle.timeScopeParamNames,
        bundleParams: bundle.params,
      }).params
    : bundle.params;

  const buildId = randomUUID();
  const outputFileTemplate = `${settings.fileNameTemplate}${buildIdSuffix(buildId)}`;
  const env = buildCollectorEnv({
    collectorOs,
    artifacts: pre.artifacts,
    parameters: params,
    settings,
    outputFileTemplate,
    timeoutSeconds: bundle.timeoutSeconds,
    password,
  });
  checkAgainstDefinition(def, env);
  const kind = collectorOs === GENERIC_COLLECTOR_OS ? "package" : "embedded";
  const fallbackEnv = kind === "embedded" ? genericFallback(def, env) : undefined;
  const serverIdentity = await veloServerIdentity(velo); // the build stays bound to this server (#3336)
  const flowId = await launchCollectorFlow(velo, env);

  const build: CollectorBuild = {
    buildId,
    bundleId: bundle.id,
    bundleName: bundle.name,
    os: bundle.os,
    arch: arch as CollectorArch,
    collectorOs,
    kind,
    artifacts: [...pre.artifacts],
    superTimelineOnly: bundle.superTimelineOnly === true,
    ...(timeScope ? { timeScope } : {}),
    encryption: settings.encryption,
    format: settings.format,
    outputFileTemplate,
    filtersNotApplied: Object.keys(bundle.filters ?? {}).filter((a) => pre.artifacts.includes(a)),
    osExcludedArtifacts: bundle.osExcludedArtifacts,
    serverSetId: vc.setId,
    serverIdentity,
    flowId,
    state: "building",
    createdAt: new Date().toISOString(),
    createdBy: requestAuthentication(req)?.identity.displayName ?? "analyst",
  };
  markBuildActive(buildId);
  await builds.create(caseId, build, settings.encryption === "auto" ? password : undefined);
  return {
    build,
    ...(settings.encryption === "auto" ? { password } : {}),
    unknownArtifacts: [...pre.unknownArtifacts],
    ...(fallbackEnv ? { fallbackEnv } : {}),
  };
}
