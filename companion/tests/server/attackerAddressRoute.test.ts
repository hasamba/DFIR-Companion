// #4029 end to end over HTTP: labelling an address raises its rows, removing the label gives them back.
import { describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const BAD = "203.0.113.66";
const row = (id: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "2026-05-02T10:00:00Z",
  description: `row ${id}`,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  sources: ["test"],
  srcIp: BAD,
  ...over,
});

async function setup(rows: ForensicEvent[]) {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-attacker-route-")));
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const forensicGateControlStore = new ForensicGateControlStore(store);
  const activityLogStore = new ActivityLogStore(store);
  const onStateChanged = vi.fn();
  const app = createApp(store, {
    stateStore,
    superTimelineStore,
    forensicGateControlStore,
    activityLogStore,
    onStateChanged,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await stateStore.save({ ...(await stateStore.load("c1")), forensicTimeline: rows });
  const put = (value: string, label: string | null) =>
    request(app).put("/cases/c1/ioc-attribution").send({ value, label, actor: "alice" });
  const grades = async () =>
    Object.fromEntries((await stateStore.load("c1")).forensicTimeline.map((e) => [e.id, e.severity]));
  return {
    app,
    store,
    stateStore,
    superTimelineStore,
    forensicGateControlStore,
    activityLogStore,
    onStateChanged,
    put,
    grades,
  };
}

describe("PUT ioc-attribution and event grades (#4029)", () => {
  // protects=label raises, unlabel restores byte for byte, one activity entry each; fails_when=a row
  // differs after the round trip or the timeline is not announced; no_claim=no browser, no AI run
  it("raises on the label and restores on its removal", async () => {
    const t = await setup([
      row("a"),
      row("b", { severity: "Medium", srcIp: undefined, dstIp: BAD }),
      row("c", { srcIp: "198.51.100.9" }),
    ]);
    const before = (await t.stateStore.load("c1")).forensicTimeline;
    expect((await t.put(BAD, "attacker")).status).toBe(200);
    expect(await t.grades()).toEqual({ a: "High", b: "High", c: "Low" });
    expect(t.onStateChanged).toHaveBeenCalledTimes(1);
    expect((await t.put(BAD, null)).status).toBe(200);
    expect((await t.stateStore.load("c1")).forensicTimeline).toEqual(before);
    await vi.waitFor(async () => {
      const mine = (await t.activityLogStore.load("c1")).filter(
        (e) => e.action === "attacker-address-grades",
      );
      expect(mine.map((e) => e.detail).reverse()).toEqual([
        `attacker address ${BAD}: 2 event(s) raised to High`,
        `attacker address ${BAD}: 2 event(s) back to their own grade`,
      ]);
    });
  });

  // protects=a second save writes nothing; fails_when=it announces a change; no_claim=none beyond protects
  it("does nothing on a repeated save, on another label and on a value that is not an address", async () => {
    const t = await setup([row("a")]);
    await t.put(BAD, "attacker");
    await t.put(BAD, "attacker");
    await t.put("evil.example", "attacker");
    await t.put("198.51.100.9", "ours");
    expect(t.onStateChanged).toHaveBeenCalledTimes(1);
  });

  // protects=a failed update is reported and repaired by saving again; fails_when=the label is lost, the
  // error is hidden or the retry does nothing; no_claim=the failure is a stubbed store error
  it("keeps the label, reports the failure, and a second save finishes the work", async () => {
    const t = await setup([row("a")]);
    const broken = vi.spyOn(t.stateStore, "updateForensicRows").mockRejectedValueOnce(new Error("disk full"));
    const res = await t.put(BAD, "attacker");
    expect(res.status).toBe(500);
    expect(res.body.error).toContain("The label was saved");
    expect(res.body.map[BAD].label).toBe("attacker");
    broken.mockRestore();
    expect(await t.grades()).toEqual({ a: "Low" });
    expect((await t.put(BAD, "attacker")).status).toBe(200);
    expect(await t.grades()).toEqual({ a: "High" });
  });

  // protects=a lowered row under the case minimum moves with its own grade; fails_when=it is lost, or
  // stored raised in the raw record; no_claim=none beyond protects
  it("moves a lowered row below the case minimum to the super-timeline at its own grade", async () => {
    const t = await setup([row("a"), row("kept", { promotedAt: "2026-05-02T11:00:00Z" })]);
    await t.put(BAD, "attacker");
    await t.forensicGateControlStore.set("c1", { minSeverity: "Medium" });
    await t.put(BAD, null);
    expect(await t.grades()).toEqual({ kept: "Low" });
    const moved = await t.superTimelineStore.get("c1", "a");
    expect(moved).toMatchObject({ severity: "Low", description: "row a" });
    expect(moved?.attackerRaise).toBeUndefined();
  });

  // protects=a row edited while the label kept it leaves with its current text; fails_when=the older raw
  // copy stays and the edit is lost with the deleted row; no_claim=rows the raw record's own cap drops
  it("refreshes a copy the super-timeline already holds before the row leaves", async () => {
    const t = await setup([row("a")]);
    await t.superTimelineStore.append("c1", [row("a")]);
    await t.put(BAD, "attacker");
    const state = await t.stateStore.load("c1");
    const edited = state.forensicTimeline.map((e) => ({
      ...e,
      description: e.description.replace("row a", "row a, corrected"),
    }));
    await t.stateStore.save({ ...state, forensicTimeline: edited });
    await t.forensicGateControlStore.set("c1", { minSeverity: "Medium" });
    expect((await t.put(BAD, null)).status).toBe(200);
    expect(await t.superTimelineStore.get("c1", "a")).toMatchObject({
      severity: "Low",
      description: "row a, corrected",
    });
  });

  // protects=no evidence is dropped when the raw copy fails; fails_when=the row is gone or can no longer
  // be found; no_claim=the failure is a stubbed store error
  it("keeps the row raised when the super-timeline copy fails, and the next save finishes", async () => {
    const t = await setup([row("a")]);
    await t.put(BAD, "attacker");
    await t.forensicGateControlStore.set("c1", { minSeverity: "Medium" });
    const broken = vi.spyOn(t.superTimelineStore, "append").mockRejectedValueOnce(new Error("busy"));
    expect((await t.put(BAD, null)).status).toBe(500);
    expect(await t.grades()).toEqual({ a: "High" });
    broken.mockRestore();
    await t.put(BAD, null);
    expect(await t.grades()).toEqual({});
    expect((await t.superTimelineStore.get("c1", "a"))?.severity).toBe("Low");
  });
});
