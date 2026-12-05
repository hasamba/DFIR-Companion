// #3334 §2 rule 6: only a clean zero-row answer means "missing"; any failure keeps the artifact.
import { describe, expect, it } from "vitest";
import {
  deleteDefinition,
  lookupLaunches,
  presenceBatch,
  presenceOf,
  type ProgramRun,
} from "../../../src/integrations/velociraptor/tempArtifactLookups.js";
import type { TempLaunch } from "../../../src/integrations/velociraptor/tempArtifactRegistry.js";

const NAME = `Custom.Hunt.Companion.files.D${"d".repeat(32)}`;
const launches: TempLaunch[] = [
  {
    kind: "hunt",
    huntId: "H.1",
    launchedAt: "2026-11-01T00:00:00.000Z",
    expiresAt: "2026-11-01T01:00:00.000Z",
  },
  { kind: "flow", clientId: "C.1", flowId: "F.1", launchedAt: "2026-11-01T00:00:00.000Z" },
];

function runner(answers: Array<ProgramRun | Error>) {
  const programs: string[] = [];
  return {
    programs,
    run: async (p: string): Promise<ProgramRun> => {
      programs.push(p);
      const next = answers.shift() ?? { rows: [], reason: "", raw: "" };
      if (next instanceof Error) throw next;
      return next;
    },
  };
}
const raw = (rows: unknown[]) => rows.map((r) => JSON.stringify(r)).join("\n");
const ok = (rows: unknown[]): ProgramRun => ({ rows, reason: "", raw: raw(rows) });

describe("lookupLaunches", () => {
  it("reads hunts naming the artifact and each recorded hunt and flow by id, in one program", async () => {
    const rows = [
      { Q: "name", hunt_id: "H.9", state: "RUNNING", expires: 1 },
      { Q: "hunt", hunt_id: "H.1", state: "STOPPED", expires: 2 },
      { Q: "flow", client_id: "C.1", session_id: "F.1", state: "FINISHED" },
    ];
    const r = runner([ok(rows)]);
    const out = await lookupLaunches(r.run, NAME, launches);
    expect(out).toEqual({
      ok: true,
      huntsByName: [{ huntId: "H.9", state: "RUNNING", expires: 1 }],
      recordedHunts: [{ huntId: "H.1", state: "STOPPED", expires: 2 }],
      recordedFlows: [{ clientId: "C.1", flowId: "F.1", state: "FINISHED" }],
    });
    expect(r.programs).toHaveLength(1);
    expect(r.programs[0]).toContain(`'${NAME}' IN start_request.artifacts`);
    expect(r.programs[0]).toContain("hunt_id='H.1'");
    expect(r.programs[0]).toContain("flows(client_id='C.1') WHERE session_id='F.1'");
  });

  it("a clean zero-row answer is missing", async () => {
    expect(await lookupLaunches(runner([ok([])]).run, NAME, launches)).toEqual({
      ok: true,
      huntsByName: [],
      recordedHunts: [],
      recordedFlows: [],
    });
  });

  it("a non-zero exit, a timeout or an error in the log is a failed check", async () => {
    for (const ans of [
      new Error("velociraptor exited with code 1"),
      new Error("Velociraptor query timed out after 60000ms"),
      { rows: [], reason: "flows: PermissionDenied", raw: "" },
    ]) {
      const out = await lookupLaunches(runner([ans]).run, NAME, launches);
      expect(out.ok).toBe(false);
    }
  });

  it("an unparseable line or an unexpected row is a failed check", async () => {
    const dropped = { rows: [], reason: "", raw: "{not json" };
    expect((await lookupLaunches(runner([dropped]).run, NAME, launches)).ok).toBe(false);
    const mixed = {
      rows: [{ Q: "name", hunt_id: "H.2", state: "STOPPED" }],
      reason: "",
      raw: '{"Q":"name","hunt_id":"H.2","state":"STOPPED"}\n{oops',
    };
    expect((await lookupLaunches(runner([mixed]).run, NAME, launches)).ok).toBe(false);
    expect((await lookupLaunches(runner([ok([{ hunt_id: "H.1" }])]).run, NAME, launches)).ok).toBe(false);
  });

  it("never interpolates an invalid recorded id", async () => {
    const r = runner([]);
    const bad: TempLaunch[] = [{ kind: "flow", clientId: "C.1' OR 1", flowId: "F.1", launchedAt: "x" }];
    expect((await lookupLaunches(r.run, NAME, bad)).ok).toBe(false);
    expect(r.programs).toEqual([]);
  });

  it("splits many launches into several programs", async () => {
    const many: TempLaunch[] = Array.from({ length: 90 }, (_, i) => ({
      kind: "flow" as const,
      clientId: "C.1",
      flowId: `F.${i}`,
      launchedAt: "x",
    }));
    const r = runner([ok([]), ok([]), ok([])]);
    expect((await lookupLaunches(r.run, NAME, many)).ok).toBe(true);
    expect(r.programs).toHaveLength(3);
  });
});

describe("presence", () => {
  it("present when the name comes back; absent on a clean zero rows with the not-known log line", async () => {
    expect(await presenceOf(runner([ok([{ name: NAME }])]).run, NAME)).toBe("present");
    const notKnown = { rows: [], reason: `artifact_definitions: artifact ${NAME} not known`, raw: "" };
    expect(await presenceOf(runner([notKnown]).run, NAME)).toBe("absent");
    expect(await presenceOf(runner([ok([])]).run, NAME)).toBe("absent");
  });
  it("any other log line or a throw is a failed check", async () => {
    expect(await presenceOf(runner([{ rows: [], reason: "PermissionDenied", raw: "" }]).run, NAME)).toEqual({
      failed: "PermissionDenied",
    });
    expect(await presenceOf(runner([new Error("timeout")]).run, NAME)).toEqual({ failed: "timeout" });
  });
  it("batch lists the Companion names; a log error fails it", async () => {
    const out = await presenceBatch(runner([ok([{ name: NAME }])]).run);
    expect(out.ok && [...out.names]).toEqual([NAME]);
    expect((await presenceBatch(runner([{ rows: [], reason: "boom", raw: "" }]).run)).ok).toBe(false);
  });
});

describe("deleteDefinition", () => {
  it("succeeds only when Velociraptor answers with the deleted name", async () => {
    expect(await deleteDefinition(runner([ok([{ D: NAME }])]).run, NAME)).toEqual({ ok: true });
    const notFound = {
      rows: [{ D: null }],
      reason: `artifact_delete: Artifact '${NAME}' not found`,
      raw: "",
    };
    expect(await deleteDefinition(runner([notFound]).run, NAME)).toMatchObject({ ok: false });
    expect(await deleteDefinition(runner([new Error("x")]).run, NAME)).toEqual({ ok: false, error: "x" });
  });
});
