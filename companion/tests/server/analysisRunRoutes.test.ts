import { describe, it, expect } from "vitest";
import { cp, mkdir, mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { withEvidenceRule } from "../../src/analysis/ai/evidenceRule.js";
import { hashManifestValue } from "../../src/analysis/analysisRunHash.js";
import { getSynthesisPrompt } from "../../src/analysis/pipeline.js";
import { IMPORT_KINDS } from "../../src/analysis/importerSpec.js";
import { BUILT_IN_IMPORT_KINDS } from "../../src/routes/analysisRuns.js";
import { defaultReportTemplate } from "../../src/reports/reportTemplate.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { ReportVersionStore } from "../../src/reports/reportVersionStore.js";
import { createApp } from "../../src/server.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-run-routes-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const analysisRunStore = new AnalysisRunStore(cases, { appVersion: "0.33.0" });
  const reportVersionStore = new ReportVersionStore(cases);
  const reportWriter = new ReportWriter(cases, stateStore, {
    analysisRuns: analysisRunStore,
    reportVersions: reportVersionStore,
  });
  const app = createApp(cases, {
    stateStore,
    analysisRunStore,
    reportVersionStore,
    reportWriter,
    appVersion: "0.33.0",
  });
  await request(app).post("/cases").send({
    caseId: "c1",
    name: "n",
    investigator: "i",
    aiProvider: null,
  });
  await enableCaseAi(cases, "c1");
  return { app, analysisRunStore, cases };
}

describe("analysis-run routes", () => {
  it("lists, verifies and compares stored manifests", async () => {
    const { app, analysisRunStore } = await harness();
    await analysisRunStore.record("c1", {
      id: "r1",
      kind: "synthesis",
      startedAt: "2026-07-31T10:00:00.000Z",
      finishedAt: "2026-07-31T10:00:01.000Z",
      versions: { schema: "synthesis/v1" },
      input: { artifacts: [], eventIds: [], entityIds: [] },
      configuration: { promptHash: hashManifestValue(withEvidenceRule(getSynthesisPrompt())) },
      output: {
        entityIds: ["f1"],
        hashes: [],
        claims: [{ id: "f1", hash: "old", evidenceEventIds: ["e1"] }],
      },
    });
    await analysisRunStore.record("c1", {
      id: "r2",
      kind: "synthesis",
      startedAt: "2026-07-31T10:01:00.000Z",
      finishedAt: "2026-07-31T10:01:01.000Z",
      versions: { schema: "synthesis/v1" },
      input: { artifacts: [], eventIds: [], entityIds: [] },
      configuration: { promptHash: hashManifestValue(withEvidenceRule(getSynthesisPrompt())) },
      output: {
        entityIds: ["f1", "f2"],
        hashes: [],
        claims: [
          { id: "f1", hash: "new", evidenceEventIds: ["e1", "e2"] },
          { id: "f2", hash: "added", evidenceEventIds: ["e3"] },
        ],
      },
    });

    const listed = await request(app).get("/cases/c1/analysis-runs");
    expect(listed.status).toBe(200);
    expect(listed.body.map((run: { id: string }) => run.id)).toEqual(["r2", "r1"]);
    const manifest = await request(app).get("/cases/c1/analysis-runs/r1");
    expect(manifest.status).toBe(200);
    expect(manifest.body.output.claims[0].evidenceEventIds).toEqual(["e1"]);
    expect((await request(app).get("/cases/c1/analysis-runs/integrity")).body.ok).toBe(true);

    const compared = await request(app).get("/cases/c1/analysis-runs/compare?from=r1&to=r2");
    expect(compared.status).toBe(200);
    expect(compared.body.added).toEqual([{ id: "f2", evidenceEventIds: ["e3"] }]);
    expect(compared.body.changed[0]).toEqual({
      id: "f1",
      beforeEvidenceEventIds: ["e1"],
      afterEvidenceEventIds: ["e1", "e2"],
    });
  });

  it("lists an import receipt's entity counts, and an older manifest's id-list lengths (#1887)", async () => {
    const { app, analysisRunStore } = await harness();
    const at = (s: number) => `2026-09-30T10:00:0${s}.000Z`;
    await analysisRunStore.record("c1", {
      id: "old",
      kind: "import",
      startedAt: at(0),
      finishedAt: at(1),
      versions: {},
      input: { artifacts: [], eventIds: [], entityIds: ["e1", "i1"] },
      output: { entityIds: ["i1", "e1", "e2"], hashes: [], claims: [] },
    });
    await analysisRunStore.record("c1", {
      id: "new",
      kind: "import",
      startedAt: at(2),
      finishedAt: at(3),
      versions: {},
      input: { artifacts: [], eventIds: [], entityIds: [], entityCount: 3 },
      output: { entityIds: ["e3"], removedEntityIds: [], entityCount: 4, hashes: [], claims: [] },
    });
    const listed = await request(app).get("/cases/c1/analysis-runs");
    const byId = Object.fromEntries(listed.body.map((run: { id: string }) => [run.id, run]));
    expect(byId.old.input.entityCount).toBe(2);
    expect(byId.old.output.entityCount).toBe(3);
    expect(byId.new.input.entityCount).toBe(3);
    expect(byId.new.output.entityCount).toBe(4);
  });

  it("replays a report into a child run and pins both runs to the report version", async () => {
    const { app, analysisRunStore, cases } = await harness();
    await analysisRunStore.record("c1", {
      id: "report-parent",
      kind: "report",
      startedAt: "2026-07-31T10:00:00.000Z",
      finishedAt: "2026-07-31T10:00:01.000Z",
      versions: { schema: "report/v1" },
      input: { artifacts: [], eventIds: [], entityIds: [] },
      configuration: { templateHash: hashManifestValue(defaultReportTemplate()) },
      output: { entityIds: [], hashes: [], claims: [] },
    });

    const replay = await request(app).post("/cases/c1/analysis-runs/report-parent/replay");
    expect(replay.status).toBe(200);
    const runs = await analysisRunStore.list("c1");
    const child = runs.find((run) => run.parentRunId === "report-parent");
    expect(child?.kind).toBe("report");

    const versions = await request(app).get("/cases/c1/report-versions");
    expect(versions.status).toBe(200);
    expect(versions.body[0].analysisRunIds).toEqual(expect.arrayContaining(["report-parent", child?.id]));
    const exported = JSON.parse(
      await readFile(join(cases.reportsDir("c1"), "analysis-runs.json"), "utf8"),
    ) as Array<{ id: string }>;
    expect(exported.map((run) => run.id)).toEqual(expect.arrayContaining(["report-parent", child?.id]));
  });

  it("blocks replay before starting when a pinned provider/model is unavailable", async () => {
    const { app, analysisRunStore } = await harness();
    await analysisRunStore.record("c1", {
      id: "synth-unavailable",
      kind: "synthesis",
      startedAt: "2026-07-31T10:00:00.000Z",
      finishedAt: "2026-07-31T10:00:01.000Z",
      versions: { schema: "synthesis/v1" },
      input: { artifacts: [], eventIds: [], entityIds: [] },
      configuration: {
        provider: "missing-provider",
        model: "missing-model",
        promptHash: hashManifestValue(withEvidenceRule(getSynthesisPrompt())),
      },
      output: { entityIds: [], hashes: [], claims: [] },
    });

    const replay = await request(app).post("/cases/c1/analysis-runs/synth-unavailable/replay");
    expect(replay.status).toBe(409);
    expect(replay.body.blockers).toContain("provider/model unavailable: missing-provider/missing-model");
    expect(await analysisRunStore.list("c1")).toHaveLength(1);
  });

  it("a run recorded before the evidence rule (#3238) reads as another prompt version", async () => {
    const { app, analysisRunStore } = await harness();
    await analysisRunStore.record("c1", {
      id: "synth-pre-rule",
      kind: "synthesis",
      startedAt: "2026-07-31T10:00:00.000Z",
      finishedAt: "2026-07-31T10:00:01.000Z",
      versions: { schema: "synthesis/v1" },
      input: { artifacts: [], eventIds: [], entityIds: [] },
      // The prompt without the rule the AI-call gate now adds: what an older run really sent.
      configuration: { promptHash: hashManifestValue(getSynthesisPrompt()) },
      output: { entityIds: [], hashes: [], claims: [] },
    });
    const replay = await request(app).post("/cases/c1/analysis-runs/synth-pre-rule/replay");
    expect(replay.status).toBe(409);
    expect(replay.body.blockers).toContain(
      `prompt version unavailable: ${hashManifestValue(getSynthesisPrompt())}`,
    );
  });

  it("refuses to read or replay a run whose manifest names another case", async () => {
    const { app, analysisRunStore, cases } = await harness();
    await analysisRunStore.record("c1", {
      id: "foreign-run",
      kind: "synthesis",
      startedAt: "2026-07-31T10:00:00.000Z",
      finishedAt: "2026-07-31T10:00:01.000Z",
      versions: { schema: "synthesis/v1" },
      input: { artifacts: [], eventIds: [], entityIds: [] },
      configuration: { promptHash: hashManifestValue(withEvidenceRule(getSynthesisPrompt())) },
      output: { entityIds: [], hashes: [], claims: [] },
    });
    await request(app).post("/cases").send({
      caseId: "c2",
      name: "n2",
      investigator: "i",
      aiProvider: null,
    });
    // A renamed archive import copies the source ledger in verbatim, so c2 holds a
    // manifest still naming c1. Authorization is checked against the route's case,
    // so replay must not accept it as a c2 run and act on c1.
    await mkdir(join(cases.stateDir("c2"), "analysis-runs"), { recursive: true });
    await cp(
      join(cases.stateDir("c1"), "analysis-runs", "foreign-run.json"),
      join(cases.stateDir("c2"), "analysis-runs", "foreign-run.json"),
    );

    expect((await request(app).get("/cases/c2/analysis-runs/foreign-run")).status).toBe(404);
    expect((await request(app).post("/cases/c2/analysis-runs/foreign-run/replay")).status).toBe(404);
    expect((await request(app).get("/cases/c1/analysis-runs/foreign-run")).status).toBe(200);
  });

  // #1107: BUILT_IN_IMPORT_KINDS (the replay-preflight inventory) was a THIRD hand-maintained copy
  // of the same kind list IMPORT_KINDS already is — and it drifted, missing okta/gws and (found
  // while fixing this) hindsight/macos/leapp/wer/linuxpersist/macospersist/rclone too. Every one of
  // those is a real, wired importer, so replay of any import of those kinds was permanently
  // blocked with "importer version unavailable" no matter what the analyst did.
  it("BUILT_IN_IMPORT_KINDS never drifts from IMPORT_KINDS again — it is derived, not hand-copied", () => {
    expect(BUILT_IN_IMPORT_KINDS).toEqual(IMPORT_KINDS.filter((k) => k !== "unknown"));
  });

  it("BUILT_IN_IMPORT_KINDS includes every real importer #1107 found missing", () => {
    for (const kind of [
      "okta",
      "mdehunting",
      "gws",
      "hindsight",
      "macos",
      "leapp",
      "wer",
      "linuxpersist",
      "macospersist",
      "rclone",
    ]) {
      expect(BUILT_IN_IMPORT_KINDS, `${kind} is a real, wired importer`).toContain(kind);
    }
  });

  it("BUILT_IN_IMPORT_KINDS excludes 'unknown' — a detection fallback, never a pinned importer version", () => {
    expect(BUILT_IN_IMPORT_KINDS).not.toContain("unknown");
  });

  it("replay no longer blocks an okta import on 'importer version unavailable' (#1107)", async () => {
    const { app, analysisRunStore } = await harness();
    await analysisRunStore.record("c1", {
      id: "okta-import",
      kind: "import",
      startedAt: "2026-07-31T10:00:00.000Z",
      finishedAt: "2026-07-31T10:00:01.000Z",
      versions: { importer: "okta/builtin-v1", schema: "investigation-state/v1" },
      input: {
        artifacts: [{ path: "imports/0001_okta.json", sha256: "a".repeat(64) }],
        eventIds: [],
        entityIds: [],
      },
      configuration: {},
      output: { entityIds: [], hashes: [], claims: [] },
    });

    const replay = await request(app).post("/cases/c1/analysis-runs/okta-import/replay");
    // The artifact file itself does not exist on disk, so this cannot fully succeed — but the
    // failure must NOT be the importer-version preflight blocker #1107 is about.
    if (replay.status === 409) {
      expect(replay.body.blockers).not.toContain("importer version unavailable: okta/builtin-v1");
    }
  });
});
