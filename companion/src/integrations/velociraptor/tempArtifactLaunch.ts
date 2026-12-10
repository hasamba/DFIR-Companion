/**
 * Record a temporary-artifact launch in the server set's registry (#3334).
 *
 * The launch holds the name's SHARED lock from artifact_set until its record is written, so a cleanup's
 * delete can never land between registering the definition and scheduling it, nor between scheduling
 * it and recording the new hunt or flow (the delete's eligibility re-check would not see it yet).
 * Recording never fails the launch: the registry logs a failed save and marks the name unsaved.
 * A launch that fails still counts as a launch for retention: its answer may be all that was lost.
 */
import { veloQueryServerIdentity } from "./collectorServerIdentity.js";
import type { TempArtifactRegistry, TempLaunch } from "./tempArtifactRegistry.js";

export async function launchTracked<T>(
  registry: TempArtifactRegistry | undefined,
  velo: unknown,
  artifact: { name: string; yaml: string },
  launch: () => Promise<{ result: T; record: TempLaunch }>,
): Promise<T> {
  if (!registry) return (await launch()).result;
  return registry.locks.shared(artifact.name, async () => {
    let launched: { result: T; record: TempLaunch };
    try {
      launched = await launch();
    } catch (err) {
      // The server may have scheduled it and only the answer was lost: restart the retention window
      // so a cleanup does not delete the definition under a flow or hunt nobody recorded.
      await registry.recordAttempt(artifact.name, new Date().toISOString());
      throw err;
    }
    const { result, record } = launched;
    const serverIdentity = await veloQueryServerIdentity(velo).catch(() => "");
    await registry.recordLaunch({
      name: artifact.name,
      definition: artifact.yaml,
      serverIdentity,
      launch: record,
    });
    return result;
  });
}

/** A hunt's launch and expiry stamps from ONE clock read, so the expiry is exactly the requested window (#3541). */
export function huntLaunchStamps(
  expiresSeconds: number,
  now = Date.now(),
): { launchedAt: string; expiresAt: string } {
  const iso = (ms: number) => new Date(ms).toISOString();
  return { launchedAt: iso(now), expiresAt: iso(now + expiresSeconds * 1000) };
}
