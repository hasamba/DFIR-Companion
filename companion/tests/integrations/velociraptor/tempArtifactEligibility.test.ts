// #3334 §2: each rule alone keeps a temporary artifact; only a name every rule clears may be deleted.
import { describe, expect, it } from "vitest";
import {
  judge,
  screen,
  type LookupResult,
  type ScreenInput,
} from "../../../src/integrations/velociraptor/tempArtifactEligibility.js";
import type {
  TempArtifactRecord,
  TempLaunch,
} from "../../../src/integrations/velociraptor/tempArtifactRegistry.js";

const NAME = `Custom.Collect.Companion.x.D${"c".repeat(32)}`;
const DAY = 86_400_000;
const T0 = Date.parse("2026-11-01T00:00:00.000Z");
const NOW = T0 + 30 * DAY;
const MICROS = (ms: number) => ms * 1000;

const flowLaunch: TempLaunch = {
  kind: "flow",
  clientId: "C.1",
  flowId: "F.1",
  launchedAt: new Date(T0).toISOString(),
};
const huntLaunch: TempLaunch = {
  kind: "hunt",
  huntId: "H.1",
  launchedAt: new Date(T0).toISOString(),
  expiresAt: new Date(T0 + 3600_000).toISOString(),
};

function record(
  launches: TempLaunch[] = [flowLaunch],
  extra: Partial<TempArtifactRecord> = {},
): TempArtifactRecord {
  return {
    name: NAME,
    definition: "name: x",
    serverIdentity: "id-A",
    firstLaunchedAt: new Date(T0).toISOString(),
    lastLaunchedAt: new Date(T0).toISOString(),
    launches,
    ...extra,
  };
}

function input(extra: Partial<ScreenInput> = {}): ScreenInput {
  return {
    record: record(),
    unsaved: false,
    identity: { id: "id-A", readable: true },
    presence: "present",
    now: NOW,
    retentionDays: 7,
    ...extra,
  };
}

const clean: LookupResult = { ok: true, recordedHunts: [], recordedFlows: [], huntsByName: [] };

describe("screen (rules 0–2 and presence)", () => {
  it("passes a tracked, saved, same-server name past retention", () => {
    expect(screen(input())).toBeNull();
  });
  it("keeps an unsaved name", () => {
    expect(screen(input({ unsaved: true }))).toMatchObject({ status: "kept", reason: "unsaved" });
  });
  it("keeps a name recorded on another server, and fails the check when the config is unreadable", () => {
    expect(screen(input({ identity: { id: "id-B", readable: true } }))).toMatchObject({
      reason: "other-server",
      text: "recorded on a different server connection",
    });
    expect(screen(input({ identity: { id: "id-A", readable: false } }))).toMatchObject({
      reason: "check-failed",
    });
  });
  it("keeps a name inside retention, measured from the last launch", () => {
    const r = screen(input({ now: T0 + 7 * DAY - 1 }));
    expect(r).toMatchObject({ reason: "retention", text: "kept until 2026-11-08" });
    expect(screen(input({ now: T0 + 7 * DAY }))).toBeNull(); // the boundary itself is past retention
  });
  it("measures retention from a hunt's expiry too", () => {
    const longHunt: TempLaunch = { ...huntLaunch, expiresAt: new Date(T0 + 10 * DAY).toISOString() };
    expect(screen(input({ record: record([longHunt]), now: T0 + 16 * DAY }))).toMatchObject({
      reason: "retention",
    });
    expect(screen(input({ record: record([longHunt]), now: T0 + 17 * DAY }))).toBeNull();
  });
  it("counts a sibling set's later launch toward retention", () => {
    const late: TempLaunch = { ...flowLaunch, flowId: "F.9", launchedAt: new Date(NOW - DAY).toISOString() };
    expect(screen(input({ siblingLaunches: [late] }))).toMatchObject({ reason: "retention" });
  });
  it("shows a deleted or absent definition as already removed, never deletable", () => {
    expect(
      screen(input({ record: record([flowLaunch], { deletedAt: "2026-11-20T00:00:00.000Z" }) })),
    ).toMatchObject({
      status: "already-removed",
    });
    expect(screen(input({ presence: "absent", now: T0 + DAY }))).toMatchObject({ status: "already-removed" });
  });
  it("a failed presence check is a failed check", () => {
    expect(screen(input({ presence: { failed: "timeout" } }))).toMatchObject({
      reason: "check-failed",
      text: "could not check: timeout",
    });
  });
});

describe("judge (rules 3–6)", () => {
  const flows = (state: string): LookupResult => ({
    ...clean,
    recordedFlows: [{ clientId: "C.1", flowId: "F.1", state }],
  });
  const hunts = (state: string, expires: unknown): LookupResult => ({
    ...clean,
    recordedHunts: [{ huntId: "H.1", state, expires }],
    huntsByName: [{ huntId: "H.1", state, expires }],
  });
  const foreign = (state: string, expires: unknown): LookupResult => ({
    ...clean,
    huntsByName: [{ huntId: "H.9", state, expires }],
  });

  it("keeps a RUNNING, WAITING or blank-state flow", () => {
    for (const s of ["RUNNING", "WAITING", "", "SOMETHING"])
      expect(judge([flowLaunch], flows(s), NOW)).toMatchObject({
        reason: "waiting-flow",
        text: "flow F.1 on C.1 has not finished",
      });
  });
  it("a FINISHED, ERROR, CANCELLED or missing flow is done", () => {
    for (const s of ["FINISHED", "ERROR", "CANCELLED", "finished"])
      expect(judge([flowLaunch], flows(s), NOW)).toEqual({ status: "eligible" });
    expect(judge([flowLaunch], clean, NOW)).toEqual({ status: "eligible" });
  });
  it("keeps an unexpired RUNNING or PAUSED hunt", () => {
    const future = MICROS(NOW + DAY);
    expect(judge([huntLaunch], hunts("RUNNING", future), NOW)).toMatchObject({
      reason: "running-hunt",
      text: "hunt H.1 is still running",
    });
    expect(judge([huntLaunch], hunts("PAUSED", future), NOW)).toMatchObject({ reason: "running-hunt" });
  });
  it("a missing, STOPPED, ARCHIVED or expired hunt is done", () => {
    expect(judge([huntLaunch], clean, NOW)).toEqual({ status: "eligible" });
    expect(judge([huntLaunch], hunts("STOPPED", MICROS(NOW + DAY)), NOW)).toEqual({ status: "eligible" });
    expect(judge([huntLaunch], hunts("ARCHIVED", undefined), NOW)).toEqual({ status: "eligible" });
    expect(judge([huntLaunch], hunts("RUNNING", MICROS(NOW - 1)), NOW)).toEqual({ status: "eligible" });
  });
  it("keeps the name for a foreign hunt that could still be active", () => {
    expect(judge([flowLaunch], foreign("RUNNING", MICROS(NOW + DAY)), NOW)).toMatchObject({
      reason: "foreign-hunt",
      text: "another hunt on this server uses it",
    });
    for (const e of [undefined, null, "", "soon", 0])
      expect(judge([flowLaunch], foreign("PAUSED", e), NOW)).toMatchObject({ reason: "foreign-hunt" });
    expect(judge([flowLaunch], foreign("UNKNOWN_STATE", undefined), NOW)).toMatchObject({
      reason: "foreign-hunt",
    });
  });
  it("a foreign hunt with a numeric past expiry, or STOPPED/ARCHIVED, does not keep it", () => {
    expect(judge([flowLaunch], foreign("RUNNING", MICROS(NOW - DAY)), NOW)).toEqual({ status: "eligible" });
    expect(judge([flowLaunch], foreign("RUNNING", String(MICROS(NOW - DAY))), NOW)).toEqual({
      status: "eligible",
    });
    expect(judge([flowLaunch], foreign("STOPPED", undefined), NOW)).toEqual({ status: "eligible" });
  });
  it("a failed lookup is a failed check, never a missing hunt or flow", () => {
    expect(judge([flowLaunch], { ok: false, message: "velociraptor exited with code 1" }, NOW)).toMatchObject(
      {
        reason: "check-failed",
        text: "could not check: velociraptor exited with code 1",
      },
    );
  });
  it("checks a sibling set's flow too", () => {
    const sibling: TempLaunch = { ...flowLaunch, clientId: "C.2", flowId: "F.2" };
    const look: LookupResult = {
      ...clean,
      recordedFlows: [{ clientId: "C.2", flowId: "F.2", state: "RUNNING" }],
    };
    expect(judge([flowLaunch, sibling], look, NOW)).toMatchObject({ reason: "waiting-flow" });
  });
});
