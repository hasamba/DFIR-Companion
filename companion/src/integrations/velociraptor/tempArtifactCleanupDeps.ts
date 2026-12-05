/**
 * What the cleanup routes and the daily sweep hand to tempArtifactCleanup.ts for one server set
 * (#3334): the set's client and registry, the other sets' registries (their launches of the same
 * name on the same server keep it too), the retention setting and the audit sinks.
 */
import type { VelociraptorClient } from "./velociraptorApi.js";
import { veloServerIdentityStrict } from "./collectorServerIdentity.js";
import type { TempArtifactRegistries } from "./tempArtifactRegistry.js";
import { writeCleanupAudit, type CleanupAuditSinks, type CleanupDeps } from "./tempArtifactCleanup.js";
import { retentionDays } from "./tempArtifactSettings.js";

export interface SetCleanupInput {
  client: Pick<VelociraptorClient, "runProgram" | "sourceNamespace">;
  registries: TempArtifactRegistries;
  setId: string;
  setName: string;
  /** Every server set id, this one included (the others' registries are consulted). */
  allSetIds: readonly string[];
  sinks: CleanupAuditSinks;
  env?: NodeJS.ProcessEnv;
}

export function cleanupDepsFor(input: SetCleanupInput): CleanupDeps {
  const { client, registries, setId } = input;
  const siblings = input.allSetIds.filter((id) => id !== setId).map((id) => registries.forSet(id));
  return {
    run: (program) => client.runProgram(program),
    identity: () => veloServerIdentityStrict(client),
    registry: registries.forSet(setId),
    siblings,
    setId,
    setName: input.setName,
    retentionDays: retentionDays(input.env),
    audit: (entry) => writeCleanupAudit(entry, input.sinks),
  };
}
