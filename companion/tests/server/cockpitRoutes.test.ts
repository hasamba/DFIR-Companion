import { describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { FindingWorkflowStore } from "../../src/analysis/findingWorkflow.js";
import { PinnedFindingsStore } from "../../src/analysis/pinnedFindings.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { FalsePositiveStore } from "../../src/analysis/falsePositive.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { ImportUndoStore, emptyUndoStack, pushCheckpoint } from "../../src/analysis/importUndo.js";

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-cockpit-routes-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const hypothesisStore = new HypothesisStore(cases);
  const findingWorkflowStore = new FindingWorkflowStore(cases);
  const pinnedFindingsStore = new PinnedFindingsStore(cases);
  const activityLogStore = new ActivityLogStore(cases);
  const importUndoStore = new ImportUndoStore(cases);
  const app = createApp(cases, {
    stateStore,
    hypothesisStore,
    findingWorkflowStore,
    pinnedFindingsStore,
    activityLogStore,
    importUndoStore,
  });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "Case", investigator: "Case Owner", aiProvider: null });
  await stateStore.save({
    ...emptyState("c1"),
    findings: [
      {
        id: "f1",
        severity: "Critical",
        confidence: 95,
        title: "Credential theft",
        description: "LSASS access",
        relatedIocs: [],
        sourceScreenshots: [],
        mitreTechniques: ["T1003"],
        relatedEventIds: ["e1"],
        firstSeen: "2026-07-30T09:00:00.000Z",
        lastUpdated: "2026-07-30T10:00:00.000Z",
        status: "open",
      },
    ],
    forensicTimeline: [
      {
        id: "e1",
        timestamp: "2026-07-30T09:00:00.000Z",
        description: "LSASS access",
        severity: "Critical",
        mitreTechniques: ["T1003"],
        relatedFindingIds: ["f1"],
        sourceScreenshots: [],
      },
    ],
    updatedAt: "2026-07-30T10:00:00.000Z",
  });
  return { app, stateStore, importUndoStore, findingWorkflowStore, pinnedFindingsStore, activityLogStore };
}

describe("cockpit routes", () => {
  it("returns a deterministic cockpit and falls back to the case investigator identity", async () => {
    const { app } = await makeApp();
    const response = await request(app).get("/cases/c1/cockpit");

    expect(response.status).toBe(200);
    expect(response.body.investigator).toBe("Case Owner");
    expect(response.body.sections.leads[0]).toMatchObject({
      id: "lead:finding:f1",
      evidenceIds: ["e1"],
    });
  });

  it("returns 404 for an unknown case without creating cockpit state", async () => {
    const { app } = await makeApp();
    expect((await request(app).get("/cases/missing/cockpit")).status).toBe(404);
    expect(
      (await request(app).post("/cases/missing/cockpit/review").send({ investigator: "Alice" })).status,
    ).toBe(404);
  });

  it("pins and assigns a finding through its owning stores while preserving cockpit audit history", async () => {
    const { app, findingWorkflowStore, pinnedFindingsStore, activityLogStore } = await makeApp();

    expect(
      (
        await request(app)
          .patch("/cases/c1/cockpit/cards/lead%3Afinding%3Af1")
          .send({ action: "pin", actor: "Alice" })
      ).status,
    ).toBe(200);
    expect(
      (
        await request(app)
          .patch("/cases/c1/cockpit/cards/lead%3Afinding%3Af1")
          .send({ action: "assign", actor: "Alice", value: "Bob" })
      ).status,
    ).toBe(200);

    expect(await pinnedFindingsStore.load("c1")).toEqual([
      expect.objectContaining({ findingId: "f1", pinnedBy: "Alice" }),
    ]);
    expect(await findingWorkflowStore.load("c1")).toEqual([
      expect.objectContaining({ findingId: "f1", assignee: "Bob" }),
    ]);

    const history = await request(app).get("/cases/c1/cockpit/history");
    expect(history.status).toBe(200);
    expect(history.body.history.map((entry: { action: string }) => entry.action)).toEqual(["pin", "assign"]);
    expect((await activityLogStore.load("c1")).map((entry) => entry.action)).toEqual([
      "cockpit-assign",
      "cockpit-pin",
    ]);
  });

  it("dismisses, defers, restores, and marks review per investigator", async () => {
    const { app } = await makeApp();
    const path = "/cases/c1/cockpit/cards/lead%3Afinding%3Af1";

    expect((await request(app).patch(path).send({ action: "dismiss", actor: "Alice" })).status).toBe(200);
    let cockpit = await request(app).get("/cases/c1/cockpit?investigator=Alice");
    expect(cockpit.body.sections.leads).toEqual([]);
    expect(cockpit.body.parked[0].id).toBe("lead:finding:f1");

    expect((await request(app).patch(path).send({ action: "restore", actor: "Alice" })).status).toBe(200);
    expect(
      (
        await request(app).patch(path).send({
          action: "defer",
          actor: "Alice",
          value: "2099-01-01T00:00:00.000Z",
        })
      ).status,
    ).toBe(200);
    cockpit = await request(app).get("/cases/c1/cockpit?investigator=Alice");
    expect(cockpit.body.parked[0]).toMatchObject({
      id: "lead:finding:f1",
      deferredUntil: "2099-01-01T00:00:00.000Z",
    });

    const reviewed = await request(app).post("/cases/c1/cockpit/review").send({ investigator: "Alice" });
    expect(reviewed.status).toBe(200);
    expect(reviewed.body.review.investigatorKey).toBe("alice");
    cockpit = await request(app).get("/cases/c1/cockpit?investigator=Alice");
    expect(cockpit.body.lastReviewedAt).toBeTruthy();
  });

  it("uses the case investigator for omitted actors and rejects incomplete action values", async () => {
    const { app, pinnedFindingsStore, activityLogStore } = await makeApp();
    const path = "/cases/c1/cockpit/cards/lead%3Afinding%3Af1";

    expect((await request(app).patch(path).send({ action: "assign" })).status).toBe(400);
    expect((await request(app).patch(path).send({ action: "defer", value: "tomorrow" })).status).toBe(400);
    expect((await request(app).patch(path).send({ action: "pin" })).status).toBe(200);

    expect(await pinnedFindingsStore.load("c1")).toEqual([
      expect.objectContaining({ findingId: "f1", pinnedBy: "Case Owner" }),
    ]);
    expect((await activityLogStore.load("c1"))[0]).toMatchObject({
      action: "cockpit-pin",
      actor: "Case Owner",
    });
  });

  it("rejects unknown cards and invalid actions", async () => {
    const { app } = await makeApp();
    expect(
      (await request(app).patch("/cases/c1/cockpit/cards/not-real").send({ action: "pin", actor: "Alice" }))
        .status,
    ).toBe(404);
    expect(
      (
        await request(app)
          .patch("/cases/c1/cockpit/cards/lead%3Afinding%3Af1")
          .send({ action: "explode", actor: "Alice" })
      ).status,
    ).toBe(400);
  });
});

describe("cockpit routes — story hosts follow the analyst's host merge (#2066)", () => {
  async function makeMergeApp(cases: CaseStore, assetOverridesStore: AssetOverridesStore) {
    const stateStore = new StateStore(cases);
    const app = createApp(cases, { stateStore, assetOverridesStore });
    await request(app)
      .post("/cases")
      .send({ caseId: "c1", name: "Case", investigator: "Case Owner", aiProvider: null });
    const staged = (id: string, timestamp: string, asset: string) => ({
      id,
      timestamp,
      description: `Execution ${id}`,
      severity: "High" as const,
      mitreTechniques: ["T1059"],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset,
    });
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [
        staged("e1", "2026-07-30T08:00:00.000Z", "WS01"),
        staged("e2", "2026-07-30T09:00:00.000Z", "ws01.sub.example"),
      ],
      updatedAt: "2026-07-30T10:00:00.000Z",
    });
    return app;
  }

  it("shows one host, by the chosen name, once the pair is merged", async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-cockpit-merge-")));
    const assetOverridesStore = new AssetOverridesStore(cases);
    const app = await makeMergeApp(cases, assetOverridesStore);

    const before = await request(app).get("/cases/c1/cockpit");
    expect(before.status).toBe(200);
    expect(before.body.story.shape.hosts).toEqual(["WS01", "ws01.sub.example"]);

    await assetOverridesStore.mergeAsset("c1", "host:ws01", "host:ws01.sub.example");
    const after = await request(app).get("/cases/c1/cockpit");
    expect(after.status).toBe(200);
    expect(after.body.story.shape.hosts).toEqual(["ws01.sub.example"]);
    expect(after.body.story.shape.hostsTotal).toBe(1);
    expect(after.body.story.stages[0].host).toBe("ws01.sub.example");
  });

  it("keeps the cockpit up, unmerged, when the merge store fails to load", async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-cockpit-merge-fail-")));
    const broken = new AssetOverridesStore(cases);
    broken.load = async () => {
      throw new Error("merge store unavailable");
    };
    const app = await makeMergeApp(cases, broken);

    const res = await request(app).get("/cases/c1/cockpit");
    expect(res.status).toBe(200);
    expect(res.body.story.shape.hosts).toEqual(["WS01", "ws01.sub.example"]);
  });
});

// #2466 — Undo clears the "last import" record and runs no re-synthesis; the digest still names it.
describe("cockpit routes — an undone import is a change since the last review (#2466)", () => {
  it("shows an undone import on the Since your last review card", async () => {
    const { app, stateStore, importUndoStore } = await makeApp();
    const current = await stateStore.load("c1");
    await importUndoStore.save(
      "c1",
      pushCheckpoint(emptyUndoStack(), {
        label: "thor (0003_thor.json)",
        at: "2026-07-30T10:00:00.000Z",
        state: { ...current, forensicTimeline: [] },
      }),
    );
    expect((await request(app).post("/cases/c1/import/undo")).status).toBe(200);

    const cockpit = await request(app).get("/cases/c1/cockpit");
    expect(cockpit.status).toBe(200);
    expect(cockpit.body.sections.changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ title: "Import undone: thor (0003_thor.json)", severity: "Low" }),
      ]),
    );
  });

  // The cockpit is polled and the stack can hold hundreds of MB of deltas: parse it only on change.
  it("re-reads the undo stack only when the stack file changed", async () => {
    const { app, stateStore, importUndoStore } = await makeApp();
    const current = await stateStore.load("c1");
    const checkpoint = (label: string) => ({
      label,
      at: "2026-07-30T10:00:00.000Z",
      state: { ...current, forensicTimeline: [] },
    });
    await importUndoStore.save("c1", pushCheckpoint(emptyUndoStack(), checkpoint("thor (0003_thor.json)")));
    const load = vi.spyOn(importUndoStore, "load");

    expect((await request(app).get("/cases/c1/cockpit")).status).toBe(200);
    expect(load).toHaveBeenCalledTimes(1);
    expect((await request(app).get("/cases/c1/cockpit")).status).toBe(200);
    expect(load).toHaveBeenCalledTimes(1); // unchanged file → cached steps

    await importUndoStore.save(
      "c1",
      pushCheckpoint(emptyUndoStack(), checkpoint("a longer label so the file size changes")),
    );
    expect((await request(app).get("/cases/c1/cockpit")).status).toBe(200);
    expect(load).toHaveBeenCalledTimes(2);
  });
});

// #3342: a false-positive mark takes the event out of the Now panel's attack chain.
describe("cockpit routes — a false-positive event leaves the story (#3342)", () => {
  async function makeFpApp() {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-cockpit-fp-")));
    const stateStore = new StateStore(cases);
    const app = createApp(cases, { stateStore });
    await request(app)
      .post("/cases")
      .send({ caseId: "c1", name: "Case", investigator: "Case Owner", aiProvider: null });
    const staged = (id: string, technique: string, severity: "High" | "Critical") => ({
      id,
      timestamp: "2026-07-30T09:00:00.000Z",
      description: `Event ${id}`,
      severity,
      mitreTechniques: [technique],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset: "WS01",
    });
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [staged("exec-1", "T1059", "High"), staged("persist-1", "T1547.001", "Critical")],
      updatedAt: "2026-07-30T10:00:00.000Z",
    });
    return { app, falsePositives: new FalsePositiveStore(cases) };
  }

  const marker = (ref: string) => ({
    id: `event:${ref.toLowerCase()}`,
    kind: "event" as const,
    ref,
    reason: "authorized-test" as const,
    note: "",
    markedAt: "2026-07-30T11:00:00.000Z",
    markedBy: "analyst",
  });
  const tactics = (body: { story: { stages: { tactic: string }[] } }) =>
    body.story.stages.map((stage) => stage.tactic);

  it("drops the stage whose only event is marked, and restores it on unmark", async () => {
    const { app, falsePositives } = await makeFpApp();
    expect(tactics((await request(app).get("/cases/c1/cockpit")).body)).toContain("Persistence");

    await falsePositives.save("c1", [marker("PERSIST-1")]);
    const marked = (await request(app).get("/cases/c1/cockpit")).body;
    expect(tactics(marked)).not.toContain("Persistence");
    expect(marked.story.missingStages).toContain("Persistence");

    await falsePositives.save("c1", []);
    expect(tactics((await request(app).get("/cases/c1/cockpit")).body)).toContain("Persistence");
  });

  it("still treats the case as holding evidence when every forensic row is marked", async () => {
    const { app, falsePositives } = await makeFpApp();
    await falsePositives.save("c1", [marker("exec-1"), marker("persist-1")]);
    const body = (await request(app).get("/cases/c1/cockpit")).body;
    expect(body.story.stages).toEqual([]);
    const blockerIds = body.sections.blockers.map((card: { id: string }) => card.id);
    expect(blockerIds).not.toContain("blocker:no-evidence");
    const gapIds = body.sections.gaps.map((card: { id: string }) => card.id);
    expect(gapIds).not.toContain("gap:import-evidence");
  });
});
