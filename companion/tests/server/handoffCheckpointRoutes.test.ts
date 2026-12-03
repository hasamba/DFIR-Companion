// #3239: publish a shift handoff as a fixed checkpoint; both shifts see the same "since handoff" list.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { NotebookStore } from "../../src/analysis/notebookStore.js";
import { FindingWorkflowStore } from "../../src/analysis/findingWorkflow.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { PlaybookHuntStore } from "../../src/analysis/playbookHuntStore.js";
import { taskFingerprint } from "../../src/analysis/playbookHunt.js";
import { createApp } from "../../src/server.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type InvestigationState,
} from "../../src/analysis/stateTypes.js";

const finding = (over: Partial<Finding>): Finding => ({
  id: "f1",
  title: "Beacon on WS-01",
  description: "periodic HTTPS",
  severity: "High",
  status: "open",
  confidence: 70,
  relatedIocs: [],
  relatedEventIds: [],
  mitreTechniques: [],
  sourceScreenshots: [],
  firstSeen: "2026-01-01T00:00:00.000Z",
  lastUpdated: "2026-01-01T00:00:00.000Z",
  ...over,
});
const ev = (id: string, asset: string, source: string): ForensicEvent =>
  ({
    id,
    timestamp: "2026-01-01T00:00:00.000Z",
    description: "logon",
    severity: "Medium",
    asset,
    sources: [source],
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }) as unknown as ForensicEvent;

async function harness() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-hcr-")));
  const stateStore = new StateStore(store);
  const notebookStore = new NotebookStore(store);
  const findingWorkflowStore = new FindingWorkflowStore(store);
  const playbookStore = new PlaybookStore(store);
  const playbookHuntStore = new PlaybookHuntStore(store);
  const app = createApp(store, {
    stateStore,
    notebookStore,
    findingWorkflowStore,
    playbookStore,
    playbookHuntStore,
  });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  const base: InvestigationState = {
    ...emptyState("c1"),
    findings: [finding({})],
    keyQuestions: [{ id: "q1", question: "Initial access?", status: "unknown", answer: "", pointer: "" }],
    nextSteps: [
      {
        id: "n1",
        priority: "high",
        action: "Collect the DC01 Security log",
        pointer: "",
        collect: { host: "DC01", logSource: "Security.evtx", issuedAfterImportSeq: 1 },
      },
    ] as InvestigationState["nextSteps"],
    forensicTimeline: [ev("1e1", "DC01", "System.evtx")],
  };
  await stateStore.save(base);
  return { app, stateStore, notebookStore, findingWorkflowStore, playbookStore, playbookHuntStore, base };
}

describe("published handoff checkpoints (#3239)", () => {
  it("freezes the brief and note, and after a re-synthesis the checkpoint is unchanged while the since-list names what moved", async () => {
    const { app, stateStore, notebookStore, findingWorkflowStore, base } = await harness();
    const pub = await request(app)
      .post("/cases/c1/handoff/checkpoints")
      .send({ note: "Check WS-03 first.\nThen DC01.", author: "alice", requestId: "r-1" });
    expect(pub.status).toBe(201);
    expect(pub.body).toMatchObject({ created: true, noteSaved: true, checkpoint: { publishedBy: "alice" } });
    const id = pub.body.checkpoint.id;

    const opened = await request(app).get(`/cases/c1/handoff/checkpoints/${id}`);
    expect(opened.status).toBe(200);
    const frozen = opened.body.checkpoint;
    expect(frozen.note).toBe("Check WS-03 first.\nThen DC01.");
    expect(frozen.brief.handoffNotes[0]).toMatchObject({ author: "alice" });
    expect(frozen.brief.openCollections).toEqual([expect.objectContaining({ host: "DC01" })]);
    expect(frozen.markdown).toContain("### Collection requests not yet satisfied");
    expect(opened.body.sinceHandoff.items).toEqual([]);
    // The note also went to the notebook, once.
    expect((await notebookStore.load("c1")).filter((n) => n.type === "handoff")).toHaveLength(1);

    // Next shift: a re-synthesis re-issues f1 under a new id and confirms it, adds a finding, answers
    // the question and drops the collect request; the asked-for log arrives; the owner changes.
    await stateStore.save({
      ...base,
      findings: [
        finding({ id: "f-new-id", status: "confirmed", lastUpdated: "2026-02-01T00:00:00.000Z" }),
        finding({ id: "f2", title: "Kerberoasting from WS-07", severity: "Critical" }),
      ],
      keyQuestions: [
        { id: "q9", question: "Initial access?", status: "answered", answer: "phish", pointer: "" },
      ],
      nextSteps: [],
      forensicTimeline: [ev("1e1", "DC01", "System.evtx"), ev("2e1", "dc01.corp.example", "Security.evtx")],
    });
    await findingWorkflowStore.patch("c1", "f-new-id", { assignee: "bob", updatedBy: "bob" });

    const a = await request(app).get(`/cases/c1/handoff/checkpoints/${id}`).query({ investigator: "alice" });
    const b = await request(app).get(`/cases/c1/handoff/checkpoints/${id}`).query({ investigator: "bob" });
    expect(a.body.checkpoint).toEqual(frozen); // the content did not change
    expect(a.body.sinceHandoff).toEqual(b.body.sinceHandoff); // both analysts see the same list
    expect(a.body.sinceHandoff.items.map((i: { kind: string }) => i.kind)).toEqual([
      "status-change",
      "owner-change",
      "finding-new",
      "question-answered",
      "collection-arrived",
    ]);

    // A retry of the same publish request returns the stored checkpoint and adds no second note.
    const again = await request(app)
      .post("/cases/c1/handoff/checkpoints")
      .send({ note: "Check WS-03 first.\nThen DC01.", requestId: "r-1" });
    expect(again.status).toBe(200);
    expect(again.body).toMatchObject({ created: false, checkpoint: { id } });
    expect((await notebookStore.load("c1")).filter((n) => n.type === "handoff")).toHaveLength(1);

    const list = await request(app).get("/cases/c1/handoff/checkpoints");
    expect(list.body.checkpoints.map((c: { id: string }) => c.id)).toEqual([id]);
    const live = await request(app).get("/cases/c1/handoff");
    expect(live.body.latestCheckpoint).toMatchObject({ id, publishedBy: "alice" });
    expect(live.body.brief.openCollections).toEqual([]); // the request was dropped by the re-synthesis
  });

  it("the cockpit shows the latest handoff as a shared baseline, the same for every analyst", async () => {
    const { app, stateStore, base } = await harness();
    const none = await request(app).get("/cases/c1/cockpit").query({ investigator: "alice" });
    expect(none.body.sinceHandoff).toBeNull();
    await request(app).post("/cases/c1/handoff/checkpoints").send({ author: "alice" });
    await stateStore.save({
      ...base,
      forensicTimeline: [...base.forensicTimeline, ev("3e1", "DC01", "Security.evtx")],
    });
    const a = (await request(app).get("/cases/c1/cockpit").query({ investigator: "alice" })).body
      .sinceHandoff;
    const b = (await request(app).get("/cases/c1/cockpit").query({ investigator: "bob" })).body.sinceHandoff;
    expect(a).toEqual(b);
    expect(a).toMatchObject({ publishedBy: "alice", count: 1 });
    expect(a.items[0].kind).toBe("collection-arrived");
  });

  it("lists suggested playbook hunts that were never deployed, open tasks only", async () => {
    const { app, playbookStore, playbookHuntStore } = await harness();
    const open = await playbookStore.add("c1", {
      title: "Check autoruns on DC01",
      description: "persistence",
    });
    const done = await playbookStore.add("c1", {
      title: "Pull the proxy logs",
      description: "",
      status: "done",
    });
    await playbookHuntStore.save("c1", {
      generatedAt: "2026-01-01T00:00:00.000Z",
      suggestions: [
        {
          taskId: open.id,
          title: "Autoruns on DC01",
          rationale: "",
          vql: "SELECT * FROM Artifact.Windows.Sys.StartupItems()",
          severity: "High",
          mitreTechniques: [],
          mode: "collection",
          targetHost: "DC01",
        },
        {
          taskId: done.id,
          title: "Proxy hunt",
          rationale: "",
          vql: "SELECT 1 FROM info()",
          severity: "Low",
          mitreTechniques: [],
          mode: "hunt",
        },
      ],
      taskHashes: { [open.id]: taskFingerprint(open), [done.id]: taskFingerprint(done) },
    });
    const brief = (await request(app).get("/cases/c1/handoff")).body.brief;
    expect(brief.huntsNotDeployed).toEqual([
      expect.objectContaining({ title: "Autoruns on DC01", targetHost: "DC01" }),
    ]);
    expect(brief.huntsNotDeployedNotShown).toBe(0);
  });

  it("404 for an unknown checkpoint, 400 for an oversized note", async () => {
    const { app } = await harness();
    expect(
      (await request(app).get("/cases/c1/handoff/checkpoints/hc-20260101T000000000Z-abcdef")).status,
    ).toBe(404);
    expect(
      (
        await request(app)
          .post("/cases/c1/handoff/checkpoints")
          .send({ note: "x".repeat(4001) })
      ).status,
    ).toBe(400);
  });
});

describe("since-handoff keeps dismissals and outcome statements (#3239 review)", () => {
  it("a finding marked false positive after the handoff is a status change to dismissed, not gone", async () => {
    const { app } = await harness();
    const id = (await request(app).post("/cases/c1/handoff/checkpoints").send({ author: "alice" })).body
      .checkpoint.id;
    await request(app)
      .post("/cases/c1/false-positive")
      .send({ kind: "finding", ref: "Beacon on WS-01", reason: "authorized-test", markedBy: "bob" });
    const since = (await request(app).get(`/cases/c1/handoff/checkpoints/${id}`)).body.sinceHandoff;
    expect(since.items).toEqual([
      expect.objectContaining({ kind: "status-change", detail: "open → dismissed" }),
    ]);
  });
});
