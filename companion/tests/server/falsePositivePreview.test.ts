import { describe, it, expect } from "vitest";
import { mkdtemp, readdir, readFile, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { LearnedPatternStore } from "../../src/analysis/learnedPatternStore.js";
import { FP_RESET_POINTER } from "../../src/analysis/fpCascade.js";
import { emptyState, type Finding, type InvestigationState } from "../../src/analysis/stateTypes.js";

// #3233: the preview route must name exactly the items the real mark changes, for the same case state,
// and must leave the case byte-for-byte as it found it (no marker, no activity entry, no stale badge).

const NOW = "2026-11-01T00:00:00.000Z";
const finding = (id: string, title: string, extra: Partial<Finding> = {}): Finding => ({
  id,
  title,
  description: "",
  severity: "High",
  relatedIocs: [],
  sourceScreenshots: [],
  mitreTechniques: [],
  firstSeen: NOW,
  lastUpdated: NOW,
  status: "open",
  ...extra,
});

function caseState(): InvestigationState {
  return {
    ...emptyState("c1"),
    findings: [
      finding("f1", "Mimikatz on HOST-A", { relatedEventIds: ["e1"], relatedIocs: ["i1"] }),
      finding("f2", "Beacon to 203.0.113.9", { relatedEventIds: ["e2"] }),
      finding("f3", "Old dismissed thing"),
    ],
    iocs: [
      { id: "i1", type: "domain", value: "evil.example.com" },
      { id: "i2", type: "ipv4", value: "203.0.113.9" },
    ] as InvestigationState["iocs"],
    keyQuestions: [
      {
        id: "q1",
        question: "Credential theft?",
        status: "answered",
        answer: "yes",
        pointer: "",
        relatedFindingIds: ["f1"],
      },
      { id: "q2", question: "Which host?", status: "partial", answer: "HOST-A", pointer: "see f1" },
      {
        id: "q3",
        question: "C2?",
        status: "answered",
        answer: "yes",
        pointer: "",
        relatedFindingIds: ["f2"],
      },
      {
        id: "q4",
        question: "Watson's answer",
        status: "answered",
        answer: "w",
        pointer: "",
        author: "watson",
        relatedFindingIds: ["f1"],
      },
      {
        id: "q5",
        question: "Already open",
        status: "unknown",
        answer: "",
        pointer: "",
        relatedFindingIds: ["f1"],
      },
    ] as InvestigationState["keyQuestions"],
    nextSteps: [
      {
        id: "s1",
        priority: "high",
        action: "Confirm the dump",
        rationale: "",
        pointer: "",
        relatedFindingIds: ["f1"],
      },
      { id: "s2", priority: "high", action: "Recheck f3", rationale: "", pointer: "" },
      { id: "s3", priority: "low", action: "Unrelated", rationale: "", pointer: "" },
    ],
    updatedAt: NOW,
  };
}

const hyp = (id: string, extra: Record<string, unknown>) => ({
  id,
  title: `Hypothesis ${id}`,
  createdAt: NOW,
  updatedAt: NOW,
  ...extra,
});
const HYPOTHESES = [
  hyp("h1", { relatedEventIds: ["e1"] }), // shares f1's event → "also review" on a finding mark
  hyp("h2", { relatedIocIds: ["i2"] }), // IOC mark of 203.0.113.9 flips it
  hyp("h3", {
    relatedEventIds: ["e9"],
    analystTouched: true,
    needsReview: true,
    reviewReason: "material change",
  }),
  hyp("h4", { description: "rests on f1" }), // names the finding
  hyp("h5", { status: "refuted", relatedEventIds: ["e1"] }), // not open → never listed
];

async function harness() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-fp-preview-")));
  const stateStore = new StateStore(store);
  const hypothesisStore = new HypothesisStore(store);
  const activityLogStore = new ActivityLogStore(store);
  const learnedPatternStore = new LearnedPatternStore(store);
  const app = createApp(store, { stateStore, hypothesisStore, activityLogStore, learnedPatternStore });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await stateStore.save(caseState());
  await writeFile(join(store.stateDir("c1"), "hypotheses.json"), JSON.stringify(HYPOTHESES));
  // An earlier dismissal (through the real route), so s2 already carries a stale badge.
  await request(app)
    .post("/cases/c1/false-positive")
    .send({ kind: "finding", ref: "Old dismissed thing", reason: "duplicate", markedBy: "ana" });
  return { app, store, stateStore, hypothesisStore };
}

async function snapshot(dir: string): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const name of await readdir(dir, { recursive: true, withFileTypes: true })) {
    // SQLite's own -shm/-wal companions appear on any read; they hold no case content of their own.
    if (!name.isFile() || /-(shm|wal)$/.test(name.name)) continue;
    const p = join(name.parentPath, name.name);
    out[p] = (await readFile(p)).toString("base64");
  }
  return out;
}

type Ids = { questions: string[]; nextSteps: string[]; hypotheses: string[] };

async function changedOnDisk(
  h: Awaited<ReturnType<typeof harness>>,
  before: InvestigationState,
  hypsBefore: unknown[],
): Promise<Ids> {
  const after = await h.stateStore.loadOverview("c1");
  const hypsAfter = await h.hypothesisStore.load("c1");
  const qBefore = new Map(before.keyQuestions.map((q) => [q.id, q]));
  const sBefore = new Map(before.nextSteps.map((s) => [s.id, s]));
  const hBefore = new Map((hypsBefore as { id: string }[]).map((x) => [x.id, JSON.stringify(x)]));
  return {
    questions: after.keyQuestions
      .filter((q) => {
        const b = qBefore.get(q.id)!;
        const reopened = b.status !== "unknown" && q.status === "unknown" && q.pointer === FP_RESET_POINTER;
        const disagreement = JSON.stringify(b.synthesisDisagrees) !== JSON.stringify(q.synthesisDisagrees);
        return reopened || disagreement;
      })
      .map((q) => q.id)
      .sort(),
    nextSteps: after.nextSteps
      .filter((s) => s.staleReSynth && !sBefore.get(s.id)!.staleReSynth)
      .map((s) => s.id)
      .sort(),
    hypotheses: hypsAfter
      .filter((x) => hBefore.get(x.id) !== JSON.stringify(x))
      .map((x) => x.id)
      .sort(),
  };
}

async function parity(route: "single" | "batch", body: Record<string, unknown>) {
  const h = await harness();
  const caseDir = h.store.caseDir("c1");
  const before = await h.stateStore.loadOverview("c1");
  const hypsBefore = await h.hypothesisStore.load("c1");
  const filesBefore = await snapshot(caseDir);
  const items = route === "single" ? [body] : (body.items as unknown[]);
  const preview = await request(h.app)
    .post("/cases/c1/false-positive/preview")
    .send(route === "single" ? { items } : body);
  expect(preview.status).toBe(200);
  // The preview saved nothing: every file in the case (state, markers, activity log, hypotheses,
  // learned patterns) is byte-identical.
  expect(await snapshot(caseDir)).toEqual(filesBefore);
  // A write would sit in SQLite's WAL (skipped above), so compare the stored state itself too.
  expect(await h.stateStore.loadOverview("c1")).toEqual(before);
  const path = route === "single" ? "/cases/c1/false-positive" : "/cases/c1/false-positive/batch";
  expect((await request(h.app).post(path).send(body)).status).toBe(200);
  const applied = await changedOnDisk(h, before, hypsBefore);
  const a = preview.body.affected as Record<string, { id: string }[]>;
  const previewed: Ids = {
    questions: a.questions.map((x) => x.id).sort(),
    nextSteps: a.nextSteps.map((x) => x.id).sort(),
    hypotheses: a.hypotheses.map((x) => x.id).sort(),
  };
  expect(previewed).toEqual(applied);
  return preview.body;
}

describe("POST /cases/:id/false-positive/preview (#3233)", () => {
  it("one of two rule findings with one title: preview == save, the other's question stays (#4192)", async () => {
    const title = "Script commands on SRV-DEMO";
    const h = await harness();
    const question = (id: string, findingId: string) => ({
      id,
      question: id,
      status: "answered" as const,
      answer: "yes",
      pointer: "",
      relatedFindingIds: [findingId],
    });
    await h.stateStore.save({
      ...caseState(),
      findings: [finding("f-cmd-e5", title), finding("f-cmd-e6", title)],
      keyQuestions: [question("q5", "f-cmd-e5"), question("q6", "f-cmd-e6")],
    });
    const items = [{ kind: "finding", ref: title, reason: "authorized-test", findingId: "f-cmd-e6" }];
    const preview = await request(h.app).post("/cases/c1/false-positive/preview").send({ items });
    expect(preview.body.affected.questions.map((q: { id: string }) => q.id)).toEqual(["q6"]);
    const saved = await request(h.app).post("/cases/c1/false-positive").send(items[0]);
    expect(saved.body.at(-1)).toMatchObject({ ref: title, findingId: "f-cmd-e6" });
    const after = await h.stateStore.loadOverview("c1");
    expect(after.keyQuestions.map((q) => [q.id, q.status])).toEqual([
      ["q5", "answered"],
      ["q6", "unknown"],
    ]);
  });

  it("a finding mark: preview == save, and lists hypotheses that cite it separately", async () => {
    const body = await parity("single", {
      kind: "finding",
      ref: "Mimikatz on HOST-A",
      reason: "authorized-test",
    });
    const a = body.affected;
    expect(a.questions.map((q: { id: string; outcome: string }) => [q.id, q.outcome])).toEqual([
      ["q1", "reopens"],
      ["q2", "reopens"],
      ["q4", "watson-disagreement"],
    ]);
    expect(a.nextSteps.map((s: { id: string }) => s.id)).toEqual(["s1"]); // s2 was already stale
    expect(a.hypotheses).toEqual([]);
    expect(a.alsoReview.map((x: { id: string; basis: string }) => [x.id, x.basis])).toEqual([
      ["h1", "shared-event"],
      ["h4", "names-finding"],
    ]);
  });

  it("an IOC mark: the hypothesis the save flips is listed as changed, not as 'also review'", async () => {
    const body = await parity("single", { kind: "ioc", ref: "203.0.113.9", reason: "known-good-tool" });
    expect(body.affected.hypotheses).toEqual([
      { id: "h2", title: "Hypothesis h2", outcome: "status-unknown" },
    ]);
    expect(body.affected.questions).toEqual([]);
  });

  it("a bulk mark gives one combined preview, including a reason-only hypothesis change", async () => {
    const body = await parity("batch", {
      reason: "detection-misfire",
      items: [
        { kind: "event", ref: "e9" },
        { kind: "finding", ref: "Beacon to 203.0.113.9" },
      ],
    });
    expect(body.items).toBe(2);
    expect(body.affected.questions.map((q: { id: string }) => q.id)).toEqual(["q3"]);
    expect(body.affected.hypotheses).toEqual([{ id: "h3", title: "Hypothesis h3", outcome: "flagged" }]);
  });

  it("rejects a body with no valid item and writes nothing", async () => {
    const h = await harness();
    const filesBefore = await snapshot(h.store.caseDir("c1"));
    const res = await request(h.app)
      .post("/cases/c1/false-positive/preview")
      .send({ items: [{ ref: "" }] });
    expect(res.status).toBe(400);
    expect(await snapshot(h.store.caseDir("c1"))).toEqual(filesBefore);
  });

  it("does not run the legacy marker migration (no false-positive.json created)", async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-fp-preview-legacy-")));
    const stateStore = new StateStore(store);
    const app = createApp(store, { stateStore });
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    await stateStore.save(caseState());
    await mkdir(store.stateDir("c1"), { recursive: true });
    await writeFile(
      join(store.stateDir("c1"), "legitimate.json"),
      JSON.stringify([
        {
          id: "finding:old dismissed thing",
          kind: "finding",
          ref: "Old dismissed thing",
          note: "",
          markedAt: NOW,
        },
      ]),
    );
    const filesBefore = await snapshot(store.caseDir("c1"));
    const res = await request(app)
      .post("/cases/c1/false-positive/preview")
      .send({ items: [{ kind: "finding", ref: "Mimikatz on HOST-A", reason: "duplicate" }] });
    expect(res.status).toBe(200);
    expect(await snapshot(store.caseDir("c1"))).toEqual(filesBefore);
    // f3 was already rejected by the legacy marker, so only f1's dependants are new.
    expect(res.body.affected.questions.map((q: { id: string }) => q.id)).toEqual(["q1", "q2", "q4"]);
  });
});
