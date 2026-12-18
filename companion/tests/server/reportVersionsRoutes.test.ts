import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { ScopeStore } from "../../src/analysis/scope.js";
import { FalsePositiveStore } from "../../src/analysis/falsePositive.js";
import { ReportMetaStore } from "../../src/reports/reportMeta.js";
import { ReportVersionStore } from "../../src/reports/reportVersionStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";

async function harness(withReleaseIntegrity = false) {
  const root = await mkdtemp(join(tmpdir(), "dfir-rv-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const reportMetaStore = new ReportMetaStore(store);
  const reportVersionStore = new ReportVersionStore(store);
  const analysisRunStore = new AnalysisRunStore(store, { appVersion: "test" });
  const custodyStore = new CustodyStore(store);
  const reportWriter = new ReportWriter(store, stateStore, {
    scope: new ScopeStore(store),
    falsePositives: new FalsePositiveStore(store),
    reportMeta: reportMetaStore,
    reportVersions: reportVersionStore,
    ...(withReleaseIntegrity ? { analysisRuns: analysisRunStore } : {}),
  });
  const app = createApp(store, {
    stateStore,
    reportWriter,
    reportMetaStore,
    reportVersionStore,
    analysisRunStore,
    custodyStore,
    activityLogStore: new ActivityLogStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, store };
}

describe("report-versions routes", () => {
  it("returns [] before any report has been generated", async () => {
    const { app } = await harness();
    const res = await request(app).get("/cases/c1/report-versions");
    expect(res.status).toBe(200);
    expect(res.body).toEqual([]);
  });

  it("records a version on each distinct report generation", async () => {
    const { app } = await harness();
    await request(app).put("/cases/c1/report-meta").send({ organization: "ExampleCorp" });
    expect((await request(app).post("/cases/c1/report")).status).toBe(200);

    const afterFirst = await request(app).get("/cases/c1/report-versions");
    expect(afterFirst.body).toHaveLength(1);
    expect(afterFirst.body[0].version).toBe("v1");

    // Regenerating with nothing changed must not add a second version.
    expect((await request(app).post("/cases/c1/report")).status).toBe(200);
    expect((await request(app).get("/cases/c1/report-versions")).body).toHaveLength(1);

    // A change to report-meta changes the rendered markdown, so it adds v2.
    await request(app).put("/cases/c1/report-meta").send({ organization: "NewCorp Inc" });
    expect((await request(app).post("/cases/c1/report")).status).toBe(200);
    const afterSecond = await request(app).get("/cases/c1/report-versions");
    expect(afterSecond.body).toHaveLength(2);
    expect(afterSecond.body[0].version).toBe("v2"); // newest first
  });

  it("diffs findings/IOCs/timeline between two versions", async () => {
    const { app, store } = await harness();
    const { StateStore: SS } = await import("../../src/analysis/stateStore.js");
    const stateStore = new SS(store);
    const { emptyState } = await import("../../src/analysis/stateTypes.js");

    const s1 = emptyState("c1");
    s1.findings.push({
      id: "f1",
      severity: "Low",
      title: "Suspicious login",
      description: "d",
      relatedIocs: [],
      sourceScreenshots: [],
      mitreTechniques: [],
      firstSeen: "t0",
      lastUpdated: "t1",
      status: "open",
    });
    await stateStore.save(s1);
    await request(app).post("/cases/c1/report");
    const v1 = (await request(app).get("/cases/c1/report-versions")).body[0];

    const s2 = emptyState("c1");
    s2.findings.push({
      id: "f1",
      severity: "Critical",
      title: "Suspicious login",
      description: "d",
      relatedIocs: [],
      sourceScreenshots: [],
      mitreTechniques: [],
      firstSeen: "t0",
      lastUpdated: "t1",
      status: "open",
    });
    s2.findings.push({
      id: "f2",
      severity: "High",
      title: "Ransomware deployed",
      description: "d",
      relatedIocs: [],
      sourceScreenshots: [],
      mitreTechniques: [],
      firstSeen: "t0",
      lastUpdated: "t1",
      status: "open",
    });
    await stateStore.save(s2);
    await request(app).post("/cases/c1/report");
    const v2 = (await request(app).get("/cases/c1/report-versions")).body[0];

    const diff = await request(app).get(`/cases/c1/report-versions/diff?from=${v1.id}&to=${v2.id}`);
    expect(diff.status).toBe(200);
    expect(diff.body.findings.added).toEqual(["Ransomware deployed"]);
    expect(diff.body.findings.severityChanged).toEqual([
      { title: "Suspicious login", from: "Low", to: "Critical" },
    ]);
  });

  it("reports a Case Details change the evidence diff cannot see (#1779)", async () => {
    const { app } = await harness();
    await request(app).put("/cases/c1/report-meta").send({ organization: "ExampleCorp" });
    await request(app).post("/cases/c1/report");
    const v1 = (await request(app).get("/cases/c1/report-versions")).body[0];
    await request(app)
      .put("/cases/c1/report-meta")
      .send({ organization: "ExampleCorp", incidentId: "INC-7" });
    await request(app).post("/cases/c1/report");
    const v2 = (await request(app).get("/cases/c1/report-versions")).body[0];
    expect(v2.id).not.toBe(v1.id);

    const diff = await request(app).get(`/cases/c1/report-versions/diff?from=${v1.id}&to=${v2.id}`);
    expect(diff.status).toBe(200);
    expect(diff.body.findings.added).toEqual([]);
    expect(diff.body.report.caseDetailsChanged).toEqual(["incidentId"]);
    expect(diff.body.report.textChanged).toBe(true);

    const same = await request(app).get(`/cases/c1/report-versions/diff?from=${v2.id}&to=${v2.id}`);
    expect(same.body.report).toEqual({ textChanged: false, caseDetailsChanged: [] });
  });

  it("restores a prior version's editable report-meta", async () => {
    const { app } = await harness();
    await request(app).put("/cases/c1/report-meta").send({ organization: "OriginalCorp" });
    await request(app).post("/cases/c1/report");
    const v1 = (await request(app).get("/cases/c1/report-versions")).body[0];

    await request(app).put("/cases/c1/report-meta").send({ organization: "OverwrittenCorp" });
    expect((await request(app).get("/cases/c1/report-meta")).body.organization).toBe("OverwrittenCorp");

    const restore = await request(app).post(`/cases/c1/report-versions/${v1.id}/restore`);
    expect(restore.status).toBe(200);
    expect(restore.body.organization).toBe("OriginalCorp");
    expect((await request(app).get("/cases/c1/report-meta")).body.organization).toBe("OriginalCorp");
  });

  it("404s a diff/restore against an unknown version id", async () => {
    const { app } = await harness();
    expect((await request(app).get("/cases/c1/report-versions/diff?from=ghost&to=ghost2")).status).toBe(404);
    expect((await request(app).post("/cases/c1/report-versions/ghost/restore")).status).toBe(404);
  });

  it("404s a self-approve against an unknown version id and records nothing (#3780)", async () => {
    const { app, store } = await harness();
    const res = await request(app)
      .post("/cases/c1/report-versions/ghostver1/workflow/self-approve")
      .send({ note: "n" });
    expect(res.status).toBe(404);
    expect(res.body.error).toBe("report version not found");
    expect(existsSync(join(store.stateDir("c1"), "report-workflows", "ghostver1.json"))).toBe(false);
    const log = await request(app).get("/cases/c1/activity-log");
    expect(log.status).toBe(200);
    expect(JSON.stringify(log.body)).not.toContain("report-self-reviewed");
  });

  it("rejects a path-traversal version id instead of reading an arbitrary file (404, not 200/500)", async () => {
    const { app } = await harness();
    // Generate one real version so a valid `to` exists and can't be the reason for a 404.
    await request(app).post("/cases/c1/report");
    const real = (await request(app).get("/cases/c1/report-versions")).body[0];
    const traversal = encodeURIComponent("../../../../../../../../etc/hostname");

    const diffFrom = await request(app).get(`/cases/c1/report-versions/diff?from=${traversal}&to=${real.id}`);
    expect(diffFrom.status).toBe(404);

    const diffTo = await request(app).get(`/cases/c1/report-versions/diff?from=${real.id}&to=${traversal}`);
    expect(diffTo.status).toBe(404);

    const restore = await request(app).post(`/cases/c1/report-versions/${traversal}/restore`);
    expect(restore.status).toBe(404);
  });

  it("offers an honest solo self-review path and freezes an immutable release", async () => {
    const { app } = await harness(true);
    await request(app).put("/cases/c1/report-meta").send({ organization: "ExampleCorp" });
    await request(app).post("/cases/c1/report");
    const version = (await request(app).get("/cases/c1/report-versions")).body[0];
    expect(version.workflow.status).toBe("draft");

    const workflow = await request(app).get(`/cases/c1/report-versions/${version.id}/workflow`);
    expect(workflow.body.reviewMode).toBe("solo");
    expect(
      (
        await request(app)
          .post(`/cases/c1/report-versions/${version.id}/workflow/submit`)
          .send({ reviewerId: "someone" })
      ).status,
    ).toBe(409);

    const approved = await request(app)
      .post(`/cases/c1/report-versions/${version.id}/workflow/self-approve`)
      .send({ note: "Checked evidence links and limitations." });
    expect(approved.status).toBe(200);
    expect(approved.body.approvals[0].independent).toBe(false);

    const released = await request(app)
      .post(`/cases/c1/report-versions/${version.id}/workflow/release`)
      .send({});
    expect(released.status).toBe(201);
    expect(released.body.manifestHash).toMatch(/^[a-f0-9]{64}$/);
    expect(released.body.snapshot.meta.organization).toBe("ExampleCorp");
    expect((await request(app).get("/cases/c1/report-releases/integrity")).body.ok).toBe(true);
    const pack = await request(app).get(`/cases/c1/report-releases/${released.body.id}/packs/technical`);
    expect(pack.text).toContain("ExampleCorp");
    // Built through the shared attachment helper, like every other download (#845, #849).
    expect(pack.headers["content-disposition"]).toBe(
      `attachment; filename="technical-${released.body.id}.md"`,
    );
  });

  it("requires explicit supersession and leaves the prior released snapshot unchanged", async () => {
    const { app } = await harness(true);
    await request(app).put("/cases/c1/report-meta").send({ organization: "First version" });
    await request(app).post("/cases/c1/report");
    const firstVersion = (await request(app).get("/cases/c1/report-versions")).body[0];
    await request(app)
      .post(`/cases/c1/report-versions/${firstVersion.id}/workflow/self-approve`)
      .send({ note: "Self-reviewed" });
    const firstRelease = (
      await request(app).post(`/cases/c1/report-versions/${firstVersion.id}/workflow/release`).send({})
    ).body;

    await request(app).put("/cases/c1/report-meta").send({ organization: "Corrected version" });
    await request(app).post("/cases/c1/report");
    const secondVersion = (await request(app).get("/cases/c1/report-versions")).body[0];
    await request(app)
      .post(`/cases/c1/report-versions/${secondVersion.id}/workflow/self-approve`)
      .send({ note: "Self-reviewed correction" });
    expect(
      (await request(app).post(`/cases/c1/report-versions/${secondVersion.id}/workflow/release`).send({}))
        .status,
    ).toBe(409);

    const secondRelease = await request(app)
      .post(`/cases/c1/report-versions/${secondVersion.id}/workflow/release`)
      .send({ supersedesReleaseId: firstRelease.id });
    expect(secondRelease.status).toBe(201);
    expect(secondRelease.body.supersedesReleaseId).toBe(firstRelease.id);
    const preserved = await request(app).get(`/cases/c1/report-releases/${firstRelease.id}`);
    expect(preserved.body.snapshot.meta.organization).toBe("First version");

    // #1779: the release diff names the Case Details field that changed.
    const releaseDiff = await request(app).get(
      `/cases/c1/report-releases/diff?from=${firstRelease.id}&to=${secondRelease.body.id}`,
    );
    expect(releaseDiff.status).toBe(200);
    expect(releaseDiff.body.report).toEqual({ textChanged: true, caseDetailsChanged: ["organization"] });
    const sameRelease = await request(app).get(
      `/cases/c1/report-releases/diff?from=${firstRelease.id}&to=${firstRelease.id}`,
    );
    expect(sameRelease.body.report).toEqual({ textChanged: false, caseDetailsChanged: [] });
  });
});
