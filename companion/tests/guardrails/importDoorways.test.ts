// GUARDRAIL: what the analyst can observe after an import does not depend on how the file got in.
//
// Each fixture goes through every doorway (importDoorways.ts) into a fresh case on the real server, and
// every observable is compared with the Import button's (`upload`, POST /import-upload). A doorway that
// skips a step its siblings take shows as a difference. importDoorwaySites.test.ts proves that no doorway
// in the code is missing here, importDoorwayGates.test.ts asks what each refuses, and
// importPaths*.test.ts runs every format through five of them.
//
// Not observable from outside, so not compared: the per-case import lock (the static test reads it from
// the code) and the live status line, which only a connected dashboard receives.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import {
  DOORWAYS,
  OBSERVABLES,
  startRig,
  type Doorway,
  type Fixture,
  type Rig,
  type Seen,
} from "./importDoorways.js";
import { DIFFERS } from "./importDoorwaysKnown.js";
import { FIXTURES } from "./importDoorwayFixtures.js";

/** A value that shows the effect happened. */
const shows = (v: unknown): boolean => (Array.isArray(v) ? v.length > 0 : Boolean(v));

describe("every doorway leaves the same case", () => {
  let rig: Rig;
  const seen = new Map<string, Map<Doorway, Seen>>();

  async function through(doorway: Doorway, fixture: Fixture): Promise<Seen> {
    const caseId = await rig.open(doorway, fixture);
    return rig.see(caseId, await rig.send(doorway, caseId, fixture));
  }

  beforeAll(async () => {
    rig = await startRig();
    await Promise.all(
      FIXTURES.map(async (fixture) => {
        const results = await Promise.all(
          DOORWAYS.map(async (d) => {
            // A refused upload records no run, so there is nothing to replay.
            if (d === "replay" && (fixture.name === "unrecognised" || fixture.name === "empty")) return null;
            return [d, await through(d, fixture)] as const;
          }),
        );
        seen.set(fixture.name, new Map(results.filter((r) => r !== null)));
      }),
    );
  }, timeBudget(240_000));
  afterAll(() => rig?.stop());

  const reference = (name: string): Seen => seen.get(name)!.get("upload")!;

  it("shows every observable on the reference doorway, so no comparison passes on nothing", () => {
    const never = OBSERVABLES.filter((k) => !FIXTURES.some((f) => shows(reference(f.name)[k])));
    expect(never).toEqual([]);
  });

  it.each(DOORWAYS.filter((d) => d !== "upload"))("%s matches the Import button", async (doorway) => {
    const wrong: Record<string, { got: unknown; expected: unknown }> = {};
    const used = new Set<string>();
    for (const fixture of FIXTURES) {
      const got = seen.get(fixture.name)!.get(doorway);
      if (!got) continue;
      const ref = reference(fixture.name);
      for (const key of OBSERVABLES) {
        const known = DIFFERS[doorway]?.[key];
        const expected = known ? known.expect(ref, fixture, got) : ref[key];
        if (JSON.stringify(got[key]) !== JSON.stringify(expected))
          wrong[`${fixture.name}.${key}`] = { got: got[key], expected };
        else if (known && JSON.stringify(expected) !== JSON.stringify(ref[key])) used.add(key);
      }
    }
    (await import("node:fs")).writeFileSync(
      `/tmp/claude-1000/s/126692814820/scratchpad/g3/${doorway}.json`,
      JSON.stringify(wrong),
    );
    expect(wrong, "differs from the Import button (importDoorwaysKnown.ts)").toEqual({});
    const stale = Object.entries(DIFFERS[doorway] ?? {})
      .filter(([k, v]) => !used.has(k) && !v.why.startsWith("not compared"))
      .map(([k]) => k);
    expect(stale, "no longer differs: remove it from importDoorwaysKnown.ts").toEqual([]);
  });
});
