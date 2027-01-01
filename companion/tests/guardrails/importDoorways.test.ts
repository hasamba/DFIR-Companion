// GUARDRAIL: what the analyst can observe after an import does not depend on how the file got in.
//
// Each fixture goes through every doorway (importDoorways.ts) into a fresh case on the real server, and
// every observable is compared with the Import button's (`upload`, POST /import-upload). A doorway that
// skips a step its siblings take shows as a difference. importDoorwaySites.test.ts proves that no doorway
// in the code is missing here, and importPaths*.test.ts runs every format through five of them.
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
import { TAGGED_SAMPLES } from "./importSamples.js";

const ROWS = ["203.0.113.7", "198.51.100.7"].map((addr, i) => ({ host: "ACME-WS01", addr, minute: 10 + i }));
const logons = ROWS.map((r) =>
  JSON.stringify({
    "@timestamp": "2026-05-14T12:10:00Z",
    computer_name: r.host,
    event_id: 4624,
    log_name: "Security",
    event_data: { TargetUserName: "alice", IpAddress: r.addr, LogonType: "3" },
  }),
).join("\n");

const FIXTURES: readonly Fixture[] = [
  // Rows the importer and the content tagger grade up and tag.
  { name: "graded", kind: "siem", file: "process.json", text: TAGGED_SAMPLES[0].render(ROWS) },
  // Nothing above Info: indicators and super-timeline rows only.
  { name: "quiet", kind: "siem", file: "logons.ndjson", text: logons },
  // A JSON shape nothing claims, read as SIEM on a guess.
  {
    name: "guessed",
    kind: "siem",
    file: "guess.json",
    text: JSON.stringify(
      ROWS.map((r) => ({ time: "2026-05-14T12:10:00Z", hostname: r.host, message: `connect ${r.addr}` })),
    ),
  },
  // The last record is cut off mid-way.
  { name: "truncated", kind: "siem", file: "cut.ndjson", text: logons.slice(0, -40) },
  { name: "unrecognised", kind: "siem", file: "notes.json", text: "[1,2,3]" },
  { name: "empty", kind: "siem", file: "empty.txt", text: "\n\n" },
];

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
  }, timeBudget(120_000));
  afterAll(() => rig?.stop());

  const reference = (name: string): Seen => seen.get(name)!.get("upload")!;

  it("shows every observable on the reference doorway, so no comparison passes on nothing", () => {
    const never = OBSERVABLES.filter((k) => !FIXTURES.some((f) => shows(reference(f.name)[k])));
    expect(never).toEqual([]);
  });

  it.each(DOORWAYS.filter((d) => d !== "upload"))("%s matches the Import button", (doorway) => {
    const wrong: Record<string, { got: unknown; expected: unknown }> = {};
    const used = new Set<string>();
    for (const fixture of FIXTURES) {
      const got = seen.get(fixture.name)!.get(doorway);
      if (!got) continue;
      const ref = reference(fixture.name);
      for (const key of OBSERVABLES) {
        const known = DIFFERS[doorway]?.[key];
        const expected = known ? known.expect(ref, fixture) : ref[key];
        if (JSON.stringify(got[key]) !== JSON.stringify(expected))
          wrong[`${fixture.name}.${key}`] = { got: got[key], expected };
        else if (known && JSON.stringify(expected) !== JSON.stringify(ref[key])) used.add(key);
      }
    }
    expect(wrong, "differs from the Import button (importDoorwaysKnown.ts)").toEqual({});
    const stale = Object.keys(DIFFERS[doorway] ?? {}).filter((k) => !used.has(k));
    expect(stale, "no longer differs: remove it from importDoorwaysKnown.ts").toEqual([]);
  });

  const limit = { timeout: timeBudget(60_000) };

  // A closed case takes no new evidence, whatever the doorway. A refused request says 423 or 400; the
  // drop folder leaves the file where it is.
  it.concurrent.each(DOORWAYS)("%s brings nothing into a closed case", limit, async (doorway) => {
    const fixture = FIXTURES[0];
    const caseId = await rig.open(`shut-${doorway}`, fixture);
    const close = () =>
      fetch(`${rig.server.base}/cases/${caseId}/status`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ status: "closed" }),
      });
    if (doorway === "replay") await rig.see(caseId, await rig.send("upload", caseId, fixture));
    const before = await rig.see(caseId, { status: 200, body: "" });
    await rig.prepare(doorway, caseId);
    expect((await close()).ok).toBe(true);
    const said = await rig.sendClosed(doorway, caseId, fixture);
    const after = await rig.see(caseId, said);
    expect([after.forensic, after.custody]).toEqual([before.forensic, before.custody]);
    if (doorway !== "drop") expect(said.status, said.body).toBeGreaterThanOrEqual(400);
  });

  // With the case's AI off, a file only a model can read is kept as evidence and no model is called.
  // A paste starts a chat round (it needs AI), and a replay needs a run an AI-off upload never records.
  it.concurrent.each(DOORWAYS.filter((d) => d !== "paste" && d !== "replay"))(
    "%s calls no model while AI is off",
    limit,
    async (doorway) => {
      const fixture = {
        name: "modelonly",
        kind: "csv",
        file: "sheet.csv",
        text: "colour,shape\nguardshade,round\n",
      };
      const caseId = await rig.open(`aioff-${doorway}`, fixture);
      const got = await rig.see(caseId, await rig.send(doorway, caseId, fixture));
      expect(rig.modelCalls("guardshade")).toBe(0);
      expect(got.forensic).toEqual([]);
      expect(got.custody.length, "the file is stored").toBeGreaterThan(0);
    },
  );

  // Files dropped together are read as one batch (#2540): the case must end as if each came alone.
  it.concurrent("a drop batch leaves what the same files uploaded one by one leave", limit, async () => {
    const files = [0, 1].map((n) => ({
      ...FIXTURES[0],
      file: `process-${n}.json`,
      text: TAGGED_SAMPLES[0].render(ROWS.map((r) => ({ ...r, minute: r.minute + 20 * n }))),
    }));
    const single = await rig.open("one-by-one", FIXTURES[0]);
    for (const f of files) await rig.see(single, await rig.send("upload", single, f));
    const batch = await rig.open("batch", FIXTURES[0]);
    await rig.drop(batch, files);
    const [a, b] = await Promise.all([single, batch].map((c) => rig.see(c, { status: 200, body: "" })));
    const content = (s: Seen) => [s.forensic, s.super, s.iocs, s.tags, [...s.custody].sort(), s.stale];
    expect(a.forensic.length).toBeGreaterThan(0);
    expect(content(b)).toEqual(content(a));
  });

  // The count above proves nothing unless the same file does reach the model with AI on.
  it.concurrent("reaches the stub model when AI is on, so the AI-off count can fail", limit, async () => {
    const text = "colour,shape\nguardtint,round\n";
    const fixture = { name: "modelon", kind: "csv", file: "sheet.csv", text };
    const caseId = await rig.open("aion", fixture, true);
    await rig.see(caseId, await rig.send("upload", caseId, fixture));
    expect(rig.modelCalls("guardtint")).toBeGreaterThan(0);
  });
});
