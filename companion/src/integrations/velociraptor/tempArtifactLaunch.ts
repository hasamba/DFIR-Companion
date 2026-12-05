/**
 * Record a temporary-artifact launch in the server set's registry (#3334).
 *
 * The launch holds the name's SHARED lock from artifact_set until its record is written, so a cleanup's
 * delete can never land between registering the definition and scheduling it, nor between scheduling
 * it and recording the new hunt or flow (the delete's eligibility re-check would not see it yet).
 * Recording never fails the launch: the registry logs a failed save and marks the name unsaved.
 */
import { veloServerIdentity } from "./collectorServerIdentity.js";
import type { TempArtifactRegistry, TempLaunch } from "./tempArtifactRegistry.js";

export async function launchTracked<T>(
  registry: TempArtifactRegistry | undefined,
  velo: unknown,
  artifact: { name: string; yaml: string },
  launch: () => Promise<{ result: T; record: TempLaunch }>,
): Promise<T> {
  if (!registry) return (await launch()).result;
  return registry.locks.shared(artifact.name, async () => {
    const { result, record } = await launch();
    const serverIdentity = await veloServerIdentity(velo).catch(() => "");
    await registry.recordLaunch({
      name: artifact.name,
      definition: artifact.yaml,
      serverIdentity,
      launch: record,
    });
    return result;
  });
}
