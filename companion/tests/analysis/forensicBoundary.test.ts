import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { AnalysisPipeline, VIEW_SUMMARY_MAX_ROWS } from "../../src/analysis/pipeline.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import {
  JEV_REVIEW_DEFAULT_ROWS,
  gradeEvents,
  type JevGraderDeps,
} from "../../src/analysis/ai/jev/jevGrader.js";
import type { JevAnswer } from "../../src/analysis/ai/jev/jevClient.js";
import { JevGradeStore } from "../../src/analysis/ai/jev/jevGradeRecord.js";
import { buildContainmentState } from "../../src/analysis/ai/jev/containmentState.js";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Finding } from "../../src/analysis/stateTypes.js";
import { psSessionSeats } from "../../src/analysis/ai/synthPsSessionSeats.js";

// THE FORENSIC / SUPER-TIMELINE RULE, made executable (#384).
//
// forensicGate.ts splits imported events by severity: Low+ into the forensic timeline, Info into the
// raw super-timeline. The model reads the forensic timeline. The rule exists because a real case
// carries tens of thousands of raw rows, and letting them into automatic analysis exhausts the token
// budget and drowns the signal that earned the forensic cut.
//
// Three analyst-initiated paths touch the raw record. Two now PROMOTE before asking, so the rule
// holds literally. The third is a documented exception. Watson's super-timeline search is a further
// documented exception: up to WATSON_MAX_SUPER_SEARCHES (2) targeted, bounded searches per analyst
// question, 100 rows each, and every row it cites is promoted into the forensic timeline before the
// turn is saved. These tests are the
// difference between that being a policy in a comment and a policy the code obeys.

// starredReport and viewSummary both parse `{ markdown }`; they are report writers, not extractors.
const VALID = JSON.stringify({ markdown: "# Report\n\nBody." });

class CapturingProvider implements AIProvider {
  name = "capturing";
  model = "test";
  lastReq: AnalyzeRequest | null = null;
  constructor(private readonly body: string) {}
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.lastReq = req;
    return { rawText: this.body };
  }
}

const ev = (over: Partial<ForensicEvent>): ForensicEvent =>
  ({
    id: "e1",
    timestamp: "2026-01-01T00:00:00Z",
    description: "d",
    severity: "Info",
    sources: [],
    ...over,
  }) as ForensicEvent;

async function harness(rawEvents: ForensicEvent[]) {
  const root = await mkdtemp(join(tmpdir(), "dfir-forensic-rule-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  await stateStore.save(emptyState("c1"));
  const superTimelineStore = new SuperTimelineStore(cases);
  if (rawEvents.length) await superTimelineStore.append("c1", rawEvents);
  const provider = new CapturingProvider(VALID);
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    superTimelineStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  return { cases, pipeline, stateStore, superTimelineStore, provider };
}

describe("starredReport promotes before the model reads", () => {
  it("moves starred raw events into the forensic timeline first", async () => {
    const { pipeline, stateStore, provider } = await harness([
      ev({ id: "raw1", description: "prefetch: EVIL.EXE", asset: "HOST" }),
      ev({ id: "raw2", description: "amcache: EVIL.EXE", asset: "HOST" }),
      ev({ id: "raw3", description: "unstarred noise", asset: "HOST" }),
    ]);

    await pipeline.starredReport("c1", ["raw1", "raw2"]);

    // Exactly what the analyst starred, and nothing else. Starring is the judgement; promotion is
    // that judgement recorded, which is what makes showing it to the model legal.
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline.map((e) => e.id).sort()).toEqual(["raw1", "raw2"]);
    expect(after.forensicTimeline.map((e) => e.id)).not.toContain("raw3");

    // The prompt renders event DESCRIPTIONS, not ids, so assert on what the model actually sees.
    const prompt = provider.lastReq!.userPrompt;
    expect(prompt).toContain("prefetch: EVIL.EXE");
    expect(prompt).not.toContain("unstarred noise");
  });

  it("records why the promotion happened", async () => {
    const { pipeline, stateStore } = await harness([ev({ id: "raw1", description: "prefetch" })]);
    await pipeline.starredReport("c1", ["raw1"]);
    const after = await stateStore.load("c1");
    // A promoted event that cannot be traced back to a reason is indistinguishable from an import
    // bug six months later.
    const notes = JSON.stringify(after);
    expect(notes).toContain("starred raw event");
  });
});

describe("viewSummary is the documented exception", () => {
  it("reads the raw record WITHOUT promoting anything", async () => {
    const { pipeline, stateStore } = await harness([
      ev({ id: "raw1", description: "row one" }),
      ev({ id: "raw2", description: "row two" }),
    ]);

    await pipeline.viewSummary("c1", {});

    // The exception is bounded by being ephemeral: it may READ the raw record, but nothing it reads
    // enters the case. Promoting here would write thousands of Info rows into the forensic timeline
    // and cause exactly the harm the rule prevents.
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline).toEqual([]);
  });

  it("caps how much of the raw record one call can read", async () => {
    const many = Array.from({ length: VIEW_SUMMARY_MAX_ROWS + 250 }, (_, i) =>
      ev({ id: `bulk${i}`, description: `row ${i}` }),
    );
    const { pipeline, provider } = await harness(many);

    await pipeline.viewSummary("c1", {});

    const prompt = provider.lastReq!.userPrompt;
    // The cap was 10,000 -- more than a model summarises usefully and more than an analyst can
    // check, which made this the widest path into the raw record in the codebase.
    const m = /EVENTS \((\d+) of (\d+)/.exec(prompt);
    expect(m).toBeTruthy();
    expect(Number(m![2])).toBeLessThanOrEqual(VIEW_SUMMARY_MAX_ROWS);
  });

  it("tells the analyst when the cap truncated their view", async () => {
    const many = Array.from({ length: VIEW_SUMMARY_MAX_ROWS + 250 }, (_, i) =>
      ev({ id: `bulk${i}`, description: `row ${i}` }),
    );
    const { pipeline, provider } = await harness(many);

    await pipeline.viewSummary("c1", {});

    // Silently summarising a slice of a 40,000-row filter would read as covering everything.
    expect(provider.lastReq!.userPrompt).toContain("capped at");
    expect(provider.lastReq!.userPrompt).toContain(String(VIEW_SUMMARY_MAX_ROWS));
  });

  it("says nothing about capping when the whole view fit", async () => {
    const { pipeline, provider } = await harness([ev({ id: "raw1" }), ev({ id: "raw2" })]);
    await pipeline.viewSummary("c1", {});
    expect(provider.lastReq!.userPrompt).not.toContain("capped at");
  });

  // The two tests above assert the MODEL is told about the cap. For a long time nothing asserted the
  // ANALYST was, and they were not: the result reported `eventCount: matched.length` — the capped
  // count, not the matched one — so a 750-row filter rendered as "500 matching events" with
  // `truncated: false` whenever those 500 fit the AI budget. The dashboard caption and the Activity
  // Log line both read from these fields, so the 250 excluded rows disappeared from every surface
  // the analyst sees. Disclosing a cap to the model and hiding it from the investigator is the
  // silent-slice failure with an extra step.
  it("reports the TRUE matched count to the analyst, not the capped one", async () => {
    const overCap = VIEW_SUMMARY_MAX_ROWS + 250;
    const { pipeline } = await harness(
      Array.from({ length: overCap }, (_, i) => ev({ id: `bulk${i}`, description: `row ${i}` })),
    );

    const result = await pipeline.viewSummary("c1", {});

    expect(result.eventCount).toBe(overCap); // what MATCHED, not what the cap let through
    expect(result.usedEvents).toBeLessThanOrEqual(VIEW_SUMMARY_MAX_ROWS);
    expect(result.truncated).toBe(true); // true even when every read row fit the AI budget
  });

  it("reports no truncation when the whole matched view was read", async () => {
    // Distinct descriptions: the store folds rows that share a timestamp AND description, so two
    // bare ev() calls would land as one row and the assertion would be measuring the dedupe.
    const { pipeline } = await harness([
      ev({ id: "raw1", description: "prefetch: ONE.EXE" }),
      ev({ id: "raw2", description: "amcache: TWO.EXE" }),
    ]);

    const result = await pipeline.viewSummary("c1", {});

    expect(result.eventCount).toBe(2);
    expect(result.usedEvents).toBe(2);
    expect(result.truncated).toBe(false);
  });
});

// A Jev stand-in that grades each row in the batch with the score at its index. At module scope
// because BOTH Jev describes below use it: the grading half and the promotion half of #1568.
const stubDeps = (scores: number[]): JevGraderDeps => ({
  mask: (t) => t,
  ask: async (_state, questions) => {
    const answers: Record<string, JevAnswer> = {};
    Object.keys(questions).forEach((qid) => {
      answers[qid] = qid.endsWith("_tool")
        ? { type: "noul", noul: 0 }
        : {
            type: "score",
            score: scores[Number(qid.slice(1))] ?? 0,
            legend: {},
            probabilities: {},
            confidence: 0.9,
          };
    });
    return { model: "jev-test", answers, usage: { inputTokens: 1, outputTokens: 1 } };
  },
});

// The Jev second grader (#1540) is the fourth path that touches the raw record, and the second
// that reads it without promoting. viewSummary earned that exception because promoting thousands
// of filtered Info rows would permanently drown the record the rule protects; this one reads the
// same pile for the same reason, so it carries the same three bounds — analyst-pressed, ephemeral,
// capped with the truncation disclosed. These assertions are what stop "ephemeral" being a comment.
//
// #1568 made the review actionable, and the clauses below did NOT weaken: GRADING still promotes
// nothing. What promotes is a separate route the analyst reaches by ticking rows — the describe
// after this one asserts that other half.
describe("the Jev review reads the raw record but never writes to it", () => {
  const rawRows = [
    ev({ id: "raw1", description: "certutil -urlcache -split -f http://h/a.txt" }),
    ev({ id: "raw2", description: "routine OS update check" }),
  ];

  it("promotes nothing: the forensic timeline is still empty after a review", async () => {
    const { stateStore } = await harness(rawRows);
    await gradeEvents(stubDeps([4, 0]), rawRows, { batchSize: 10 });
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline).toEqual([]);
  });

  it("leaves the raw record itself untouched — no severity is written back", async () => {
    const { superTimelineStore } = await harness(rawRows);
    await gradeEvents(stubDeps([4, 0]), rawRows, { batchSize: 10 });
    const { events } = await superTimelineStore.query("c1", { offset: 0, limit: 100 });
    expect(events.every((e) => e.severity === "Info")).toBe(true);
    expect(events.every((e) => !e.promotedAt)).toBe(true);
  });

  it("grades a row Critical without that grade reaching the case", async () => {
    const { stateStore } = await harness(rawRows);
    const result = await gradeEvents(stubDeps([4, 0]), rawRows, { batchSize: 10 });
    expect(result.rows[0].grade).toBe("Critical");
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
  });

  it("reads a bounded number of rows by default", () => {
    // A DEFAULT, not a ceiling: the analyst can ask for every row, because nothing is written and
    // a review that silently covers a slice answers a different question. What the boundary needs
    // is that a full read still promotes nothing — the clause above — not that a full read is
    // impossible. The route pins the uncapped path in tests/server/jevReviewRoute.test.ts.
    expect(JEV_REVIEW_DEFAULT_ROWS).toBeLessThanOrEqual(2000);
  });

  it("promotes nothing even on an uncapped read of the whole raw record", async () => {
    const many = Array.from({ length: 50 }, (_, i) => ev({ id: `bulk${i}`, description: `row ${i}` }));
    const { stateStore } = await harness(many);
    await gradeEvents(stubDeps(many.map(() => 4)), many, { batchSize: 10 });
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
  });

  // Coverage disclosure itself is asserted at the route, in tests/server/jevReviewRoute.test.ts:
  // only the route can tell a row the cap dropped from a row that was already analyzed.
});

// #1568. THE EXCEPTION AS IT NOW STANDS, in two halves that must BOTH be asserted.
//
// "It promotes nothing, writes no case state" was the whole of the third exception. It is now half
// of it. The grading pass still promotes nothing — the describe above — and an analyst who ticks
// rows can promote those rows and only those rows, which is this one.
//
// Either half alone passes while the other is broken. A review that promoted every row it graded
// would satisfy "the selection arrived" — the ticked rows would be in the timeline, along with
// everything else — and that is exactly the automatic writer the boundary exists to prevent, wearing
// the analyst's press as cover. A promotion route that promoted nothing at all would satisfy
// "grading wrote nothing" and leave the feature dead. So: grade, assert the record is untouched,
// THEN tick, and assert precisely what arrived.
//
// The precedent for the second half is `starred-report` and `explain`: both promote exactly what the
// analyst picked, and neither is read as a boundary violation, because an analyst-gated promotion is
// a decision being recorded rather than a pass writing to the record on its own.
describe("grading promotes nothing; an analyst's selection promotes exactly itself (#1568)", () => {
  const archive = [
    ev({ id: "raw1", description: "certutil -urlcache -split -f http://h/a.txt" }),
    ev({ id: "raw2", description: "vssadmin delete shadows /all /quiet" }),
    ev({ id: "raw3", description: "routine OS update check" }),
  ];

  /** The same harness, plus the HTTP app — promotion is only reachable through the route. */
  async function appHarness() {
    const built = await harness(archive);
    const app = createApp(built.cases, {
      pipeline: built.pipeline,
      stateStore: built.stateStore,
      superTimelineStore: built.superTimelineStore,
    });
    return { ...built, app };
  }

  it("grades the whole archive Critical and the forensic timeline is still empty", async () => {
    const { stateStore } = await appHarness();

    const result = await gradeEvents(stubDeps([4, 4, 4]), archive, { batchSize: 10 });

    expect(result.rows.every((r) => r.grade === "Critical")).toBe(true);
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
  });

  it("promotes the ticked rows, at the model's grade, and leaves the rest in the archive", async () => {
    const { app, cases, stateStore, superTimelineStore } = await appHarness();
    // What a review graded, as the server recorded it (#1578). The route reads the grade from here;
    // the analyst's tick sends only the row id.
    await new JevGradeStore(cases).record("c1", "jev-test", [
      { id: "raw1", grade: "High", confidence: 0.9, score: 3.2 },
      { id: "raw2", grade: "Critical", confidence: 0.8, score: 3.7 },
      { id: "raw3", grade: "Critical", confidence: 0.8, score: 3.7 },
    ]);

    const res = await request(app)
      .post("/cases/c1/jev/promote")
      .send({ rows: [{ id: "raw1" }, { id: "raw2" }] });

    expect(res.status).toBe(200);
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline.map((e) => e.id).sort()).toEqual(["raw1", "raw2"]);
    expect(after.forensicTimeline.find((e) => e.id === "raw1")?.severity).toBe("High");
    expect(after.forensicTimeline.find((e) => e.id === "raw2")?.severity).toBe("Critical");
    // Not a severity an analyst or the content tagger set: the row says which review graded it,
    // how confident the model was, and which model it was.
    expect(JSON.stringify(after.forensicTimeline)).toContain("missed-evidence");
    expect(JSON.stringify(after.forensicTimeline)).toContain("jev-test");
    // The raw record keeps its own copy at its own severity. Promotion copies up; it does not
    // rewrite the archive, and the untouched row is still Info down there.
    const { events } = await superTimelineStore.query("c1", { offset: 0, limit: 100 });
    expect(events.every((e) => e.severity === "Info")).toBe(true);
  });

  it("promotes nothing when the analyst tick list is empty", async () => {
    const { app, stateStore } = await appHarness();
    const res = await request(app).post("/cases/c1/jev/promote").send({ rows: [] });
    expect(res.status).toBe(400);
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
  });
});

// #1554. THE NEW GUARANTEE, and the reason the second look became a button.
//
// Synthesis used to end by sweeping the raw record for the terms its own conclusions implied,
// promoting the matches and re-synthesizing — all inside one `synthesize()` call. It was the only
// automatic path that WROTE to the forensic record: the analyst never asked for those rows, never
// saw what was coming, and could not tell them from an import's. The rule above says the model may
// not read the super-timeline; the sweep obeyed it literally by promoting first, which is exactly
// how an automatic writer hides inside a rule about reading.
//
// So: a bare synthesize() promotes nothing and never touches the raw record at all. The promotion
// lives behind ai/secondLookRun.ts, which an analyst presses. Both halves are asserted, because
// either one alone can pass while the other is broken — a sweep that queried the store and promoted
// nothing would satisfy the first, and a promotion from some other source would satisfy the second.
describe("a bare synthesize() never touches the raw record (#1554)", () => {
  // A minimal, schema-valid synthesis delta that ASKS for the raw row below by keyword. If the sweep
  // were still wired in, this is the request that would pull `rawhit` into the forensic timeline.
  const SYNTH_DELTA = JSON.stringify({
    findings: [],
    iocs: [],
    mitreTechniques: [],
    forensicEvents: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "s",
    evidenceRequests: [{ keywords: ["rsync"], reason: "rows the prompt did not show" }],
  });

  async function synthHarness() {
    const root = await mkdtemp(join(tmpdir(), "dfir-forensic-synth-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const seeded = emptyState("c1");
    // Non-empty: synthesize() returns before the model call on an empty timeline, and a test that
    // proves nothing was promoted because nothing ran proves nothing at all.
    const graded = (id: string, description: string, timestamp: string) =>
      ev({
        id,
        description,
        timestamp,
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      });
    seeded.forensicTimeline.push(
      graded("e1", "powershell -enc", "2026-05-20T09:00:00Z"),
      graded("e2", "net use", "2026-05-20T11:00:00Z"),
    );
    await stateStore.save(seeded);
    const superTimelineStore = new SuperTimelineStore(cases);
    await superTimelineStore.append("c1", [
      ev({ id: "rawhit", description: "rsync -a /data nfs-01:/backup", timestamp: "2026-05-20T10:00:00Z" }),
    ]);
    const provider = new CapturingProvider(SYNTH_DELTA);
    const pipeline = new AnalysisPipeline({
      provider,
      synthesisProvider: provider,
      stateStore,
      superTimelineStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    return { pipeline, stateStore, superTimelineStore };
  }

  it("promotes nothing: the forensic timeline holds exactly what it held before", async () => {
    const { pipeline, stateStore } = await synthHarness();
    await pipeline.synthesize("c1");
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline.map((e) => e.id).sort()).toEqual(["e1", "e2"]);
    expect(after.forensicTimeline.some((e) => e.id === "rawhit")).toBe(false);
  });

  it("never queries the super-timeline", async () => {
    const { pipeline, superTimelineStore } = await synthHarness();
    const query = vi.spyOn(superTimelineStore, "query");
    const windowPage = vi.spyOn(superTimelineStore, "windowPage"); // the sweep's lean read (#3345)
    await pipeline.synthesize("c1");
    // Not one read. The sweep's candidate pool was a super-timeline query per run, so a single call
    // here means the automatic path is back, whatever it then chose to do with the rows.
    expect(query).not.toHaveBeenCalled();
    expect(windowPage).not.toHaveBeenCalled();
  });

  it("leaves the raw row in the raw record, unpromoted and unstamped", async () => {
    const { pipeline, superTimelineStore } = await synthHarness();
    await pipeline.synthesize("c1");
    const { events } = await superTimelineStore.query("c1", { offset: 0, limit: 100 });
    expect(events.map((e) => e.id)).toContain("rawhit");
    expect(events.every((e) => !e.promotedAt)).toBe(true);
  });
});

describe("the containment check reads the forensic timeline only (#1925)", () => {
  // Not a fourth exception: the check sends a finding's CITED events, resolved against the forensic
  // timeline. A cited id that lives only in the raw record is counted as missing, never fetched.
  const finding = {
    id: "f1",
    title: "t",
    description: "d",
    severity: "High",
    mitreTechniques: [],
  } as unknown as Finding;

  it("sends a cited forensic event and counts a raw-only id as not in the timeline", async () => {
    const { stateStore, superTimelineStore } = await harness([
      ev({ id: "rawonly", description: "raw secret row" }),
    ]);
    const state = {
      ...(await stateStore.load("c1")),
      forensicTimeline: [ev({ id: "e1", description: "graded row", severity: "High" })],
    };
    const query = vi.spyOn(superTimelineStore, "query");
    const out = buildContainmentState({ ...finding, relatedEventIds: ["e1", "rawonly"] }, state, (t) => t);
    expect(JSON.stringify(out.state)).toContain("graded row");
    expect(JSON.stringify(out.state)).not.toContain("raw secret row");
    expect(out.coverage).toMatchObject({ cited: 2, sent: 1, notInTimeline: 1 });
    expect(query).not.toHaveBeenCalled();
  });

  it("has no path to the super-timeline store in its route or state builder", () => {
    for (const rel of [
      "../../src/routes/containmentCheck.ts",
      "../../src/routes/containmentCheckPlaybook.ts",
      // #2515: the request the route and the AI preview both build.
      "../../src/routes/containmentCheckPrepare.ts",
      "../../src/analysis/ai/jev/containmentState.ts",
    ]) {
      const src = readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
      expect(src, rel).not.toMatch(/superTimelineStore|SuperTimelineStore|superTimeline\.js/);
    }
  });
});

describe("PowerShell session seats read the forensic timeline only (#2078)", () => {
  // The session seats send MORE of a session to the model, so they are a new way rows reach a prompt.
  // They read the scoped forensic timeline createTimelineSelection hands them, never the raw record,
  // and an Info row is never a candidate even when it sits in that input.
  const session = { sessionId: "pid:4242", processId: 4242 };
  const psEv = (id: string, severity: ForensicEvent["severity"], minute: number): ForensicEvent =>
    ev({
      id,
      severity,
      asset: "WS-01",
      timestamp: `2026-01-01T00:${String(minute).padStart(2, "0")}:00Z`,
      description: `script ${id}`,
      canonical: { powershell: session } as ForensicEvent["canonical"],
    });

  it("never seats an Info row of a High session", () => {
    const seats = psSessionSeats({
      events: [psEv("hi", "High", 0), psEv("info", "Info", 1), psEv("low", "Low", 2)],
      hostOf: (h) => h.toLowerCase(),
    });
    expect(seats.map((s) => s.event.id)).toEqual(["low"]);
  });

  it("has no path to the super-timeline store", () => {
    for (const rel of ["../../src/analysis/ai/synthPsSessionSeats.ts", "../../src/analysis/psSession.ts"]) {
      const src = readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
      expect(src, rel).not.toMatch(/superTimelineStore|SuperTimelineStore|superTimeline\.js/);
    }
  });

  it("a bare synthesize() does not pull a session row that lives only in the raw record", async () => {
    const rawOnly = psEv("raw-session-row", "Info", 5);
    const { pipeline, stateStore, superTimelineStore, provider } = await harness([rawOnly]);
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: [psEv("hi", "High", 0)] });
    const query = vi.spyOn(superTimelineStore, "query");
    await pipeline.synthesize("c1").catch(() => undefined);
    expect(query).not.toHaveBeenCalled();
    expect(JSON.stringify(provider.lastReq ?? {})).not.toContain("raw-session-row");
  });
});

describe("the Sigma re-grade reads the raw record but feeds no AI (#2206)", () => {
  // The re-grade scans the super-timeline to re-grade its copies and to lift a row a rule now grades
  // above the gate — as a normal graded row, never through promoteSuperTimeline. None of its modules
  // may reach an AI provider, a prompt or a synthesis, and none may stamp promotedAt.
  const MODULES = [
    "../../src/analysis/sigmaRegrade.ts",
    "../../src/analysis/sigmaRegradeSources.ts",
    "../../src/analysis/ingest/sigmaRegradeApply.ts",
    "../../src/routes/sigmaRegrade.ts",
    "../../src/routes/sigmaRegradePlan.ts",
  ];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("imports nothing AI-related and starts no synthesis", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      const specs = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1]);
      expect(specs.length, rel).toBeGreaterThan(0);
      for (const spec of specs)
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
      expect(src, rel).not.toMatch(/resynthesizeInBackground|\.synthesize\(|promoteSuperTimeline\(/);
    }
  });

  it("never writes promotedAt", () => {
    for (const rel of MODULES) expect(read(rel), rel).not.toMatch(/promotedAt\s*[:=](?!=)/);
  });
});

describe("hunt grading reads no raw record and starts no AI (#2670)", () => {
  // Threat-hunt grading runs at the import seam on the import's OWN rows (before demote) and grades
  // from the host counts it recorded there. One grouped summary entry per program reaches the
  // forensic timeline; nothing automatic reads the super-timeline, so the boundary rule is unchanged.
  const MODULES = [
    "../../src/analysis/huntSettle.ts",
    "../../src/analysis/huntSettleHook.ts",
    "../../src/analysis/huntInventory.ts",
    "../../src/analysis/huntInventoryStore.ts",
    "../../src/analysis/huntGrade.ts",
    "../../src/analysis/huntEntries.ts",
    "../../src/analysis/huntRarity.ts",
    "../../src/analysis/huntArtifactFields.ts",
    "../../src/analysis/huntHostKey.ts",
    "../../src/analysis/huntGradeBaseline.ts",
    "../../src/analysis/huntApprovalMatch.ts",
    "../../src/analysis/huntConfirmList.ts",
    "../../src/analysis/clientProfile.ts",
    "../../src/analysis/clientProfileStore.ts",
    "../../src/analysis/huntReportLoad.ts",
    "../../src/composition/huntGrading.ts",
    "../../src/composition/huntBaselineGrades.ts",
  ];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("never names the super-timeline", () => {
    for (const rel of MODULES) expect(read(rel), rel).not.toMatch(/superTimeline|SuperTimeline/);
  });

  it("imports nothing AI-related and starts no synthesis", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      for (const [, spec] of src.matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
      expect(src, rel).not.toMatch(/resynthesizeInBackground|\.synthesize\(|promoteSuperTimeline\(/);
    }
  });

  it("never writes promotedAt", () => {
    for (const rel of MODULES) expect(read(rel), rel).not.toMatch(/promotedAt\s*[:=](?!=)/);
  });

  it("runs at the seam after the tagger and before demote", () => {
    const seam = read("../../src/routes/importSettle.ts");
    // The tagger and the hunt step run page by page from the added ids (#2713, importSettlePaged.ts);
    // the hunt step is part of the post-tagger stage (#4072, importSettleGrade.ts).
    expect(read("../../src/routes/importSettleGrade.ts")).toContain(
      "await huntSettlePaged(store, lock, caseId, rows.addedIds",
    );
    const tag = seam.indexOf("await dualWriteAndTagPaged(");
    const hunt = seam.indexOf("await gradeAfterTagger(store, lock, caseId");
    const demote = seam.indexOf("const demoted = await demote(deps, caseId"); // + the graded rows (#2891)
    expect(tag).toBeGreaterThan(0);
    expect(hunt).toBeGreaterThan(tag);
    expect(demote).toBeGreaterThan(hunt);
  });
});

describe("the hunt re-grade reads the raw record but feeds no AI (#2670)", () => {
  // "Re-grade with current baseline" is ANALYST-PRESSED and audit-logged, like the Sigma re-grade
  // (#2206): it re-reads the case's rows from both records, demoted rows included, and rewrites the
  // grouped hunt entries as normal graded rows — never through promoteSuperTimeline, never via a model.
  const MODULES = ["../../src/analysis/huntRegrade.ts", "../../src/routes/huntRegrade.ts"];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("imports nothing AI-related and starts no synthesis", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      for (const [, spec] of src.matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
      expect(src, rel).not.toMatch(/resynthesizeInBackground|\.synthesize\(|promoteSuperTimeline\(/);
    }
  });

  it("never writes promotedAt", () => {
    for (const rel of MODULES) expect(read(rel), rel).not.toMatch(/promotedAt\s*[:=](?!=)/);
  });

  it("is reached only from its analyst-pressed route, never from the import seam", () => {
    expect(read("../../src/routes/huntRegrade.ts")).toMatch(/app\.post\("\/cases\/:id\/hunt\/regrade"/);
    for (const rel of [
      "../../src/routes/importSettle.ts",
      "../../src/analysis/huntSettle.ts",
      "../../src/composition/huntGrading.ts",
    ])
      expect(read(rel), rel).not.toMatch(/regradeHuntCase|huntRegrade/);
  });

  it("discloses how many observations the raw record has evicted", () => {
    expect(read("../../src/analysis/huntRegrade.ts")).toMatch(/evicted/);
    expect(read("../../src/routes/huntRegrade.ts")).toMatch(/no longer in the raw record/);
  });
});

describe("the Sigma dry-run reads both timelines but feeds no AI and writes nothing (#2211)", () => {
  // An analyst-pressed read of the super-timeline, like the Hunt Workbench: allowed because no model
  // sees what it reads. Its matched ids go back to the analyst only.
  const MODULES = ["../../src/analysis/sigmaDryRun.ts", "../../src/routes/sigmaCompile.ts"];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("imports nothing AI-related and starts no synthesis", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      const specs = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1]);
      expect(specs.length, rel).toBeGreaterThan(0);
      for (const spec of specs)
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
      expect(src, rel).not.toMatch(/resynthesizeInBackground|\.synthesize\(|promoteSuperTimeline\(/);
    }
  });

  it("calls no store write and no activity log", () => {
    for (const rel of MODULES)
      expect(read(rel), rel).not.toMatch(
        /\.save\(|\.append\(|\.promote|logActivity|markConclusionsOutOfDate/,
      );
  });
});

describe("a streamed cloud import writes the super-timeline and never reads it (#2303)", () => {
  // The streaming cloud import appends Info/Low rows straight to the super-timeline (the sandbox
  // precedent), after the tagger's severity rules had their chance to raise them. The rows must stay
  // where the model cannot see them: the import only appends and reads the row count for its room;
  // it never queries, scans or promotes, and its super rows never enter the forensic delta. The one
  // exception is not in these modules: they hand the store to the S3 precursor promotion, whose
  // keyed, capped read the #2563 clause at the end of this file pins.
  const MODULES = [
    "../../src/analysis/ingest/cloudStreamImport.ts",
    "../../src/analysis/ingest/cloudStreamBatch.ts",
    "../../src/analysis/ingest/cloudStreamProviders.ts",
    "../../src/analysis/ingest/cloudStreamSpray.ts",
    "../../src/analysis/cloudOutputBudget.ts",
    "../../src/analysis/cloudStreamPreGrade.ts",
  ];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("touches the super-timeline store only to append and to read its row count", () => {
    for (const rel of MODULES) {
      const calls = [...read(rel).matchAll(/superTimelineStore[?!]?\.(\w+)\(|\bstore\.(\w+)\(/g)].map(
        (m) => m[1] ?? m[2],
      );
      for (const c of calls.filter(Boolean))
        expect(
          [
            "appendReporting",
            "meta",
            "classify",
            "commit",
            "recordMembers",
            "append",
            "queryWindow",
            // The sign-in (auth observation) store's uncapped page read: a collection's own spray
            // attempts (#2493). SuperTimelineStore has no queryPage, so this cannot read super rows.
            "queryPage",
            "retentionHours",
          ],
          `${rel} calls ${c}`,
        ).toContain(c);
      expect(read(rel), rel).not.toMatch(
        /eventBatches|hostEvidence(?:Batches|Page)|\.query\(|promoteSuperTimeline|scanSuper/,
      );
    }
  });

  it("imports nothing AI-related", () => {
    for (const rel of MODULES)
      for (const [, spec] of read(rel).matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
  });

  it("its super-timeline rows never enter the forensic timeline", async () => {
    const { CloudRecordStore } = await import("../../src/analysis/cloudRecordStore.js");
    const { writeFile } = await import("node:fs/promises");
    const root = await mkdtemp(join(tmpdir(), "dfir-fb-stream-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const superTimelineStore = new SuperTimelineStore(cases);
    const pipeline = new AnalysisPipeline({
      stateStore: new StateStore(cases),
      superTimelineStore,
      cloudRecordStore: new CloudRecordStore(cases),
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const rows = Array.from({ length: 6 }, (_, i) => ({
      Id: `id-${i}`,
      CreationTime: "2026-10-01T10:00:00",
      Operation: "UserLoggedIn",
      Workload: "AzureActiveDirectory",
      RecordType: 15,
      UserId: `u${i}@example.com`,
      ClientIP: "192.0.2.4",
    }));
    const path = join(root, "ual.json");
    await writeFile(path, JSON.stringify(rows));
    const { state, disclosure } = await pipeline.importCloudFile("c1", "m365", path, {
      label: "ual.json",
      idPrefix: "fb",
      importedAt: "2026-10-02T00:00:00Z",
    });
    expect(disclosure.superWritten).toBe(6);
    const superIds = (await superTimelineStore.query("c1", { limit: 50 })).events.map((e) => e.id);
    expect(superIds.length).toBe(6);
    const forensicIds = new Set(state.forensicTimeline.map((e) => e.id));
    for (const id of superIds) expect(forensicIds.has(id)).toBe(false);
  });
});

describe("the collector-footprint tag reads no raw record and grades nothing (#2487)", () => {
  // It runs at the import tagger seam over the rows an import already hands the tagger: it never
  // queries or scans the super-timeline, feeds no AI, and writes only event tags — never a grade.
  const MODULES = [
    "../../src/analysis/cloudCollectorFootprint.ts",
    "../../src/integrations/cloudCollect/collectRuns.ts",
  ];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("touches neither timeline store and imports nothing AI-related", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      expect(src, rel).not.toMatch(
        /superTimelineStore|stateStore|eventBatches|hostEvidence(?:Batches|Page)|scanWindow|\.query\(|promote/i,
      );
      for (const [, spec] of src.matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
    }
  });

  it("never writes a severity, MITRE technique or origin", () => {
    const code = read(MODULES[0])
      .split("\n")
      .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
      .join("\n");
    expect(code).not.toMatch(/\b(severity|mitreTechniques|origin)\s*[:=](?!=)/);
  });
});

describe("the trusted-activity tag reads no raw record and grades nothing (#2561)", () => {
  // The analyst's ours/responder mark tags routine forensic rows (option A: tag only). The matcher and
  // the recompute never query or scan the super-timeline, feed no AI, and write only event tags.
  const MODULES = ["../../src/analysis/trustedSourceMarks.ts", "../../src/analysis/trustedActivitySync.ts"];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("touches neither timeline store and imports nothing AI-related", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      expect(src, rel).not.toMatch(
        /superTimelineStore|stateStore|eventBatches|hostEvidence(?:Batches|Page)|scanWindow|\.query\(|promote/i,
      );
      for (const [, spec] of src.matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
    }
  });

  it("never writes a severity, MITRE technique or origin", () => {
    for (const rel of MODULES) {
      const code = read(rel)
        .split("\n")
        .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
        .join("\n");
      expect(code, rel).not.toMatch(/\b(severity|mitreTechniques|origin)\s*[:=](?!=)/);
    }
  });
});

describe("the Athar-matched IP promotion is a bounded automatic super-timeline read (#3169)", () => {
  // A deliberate exception (ARCHITECTURE.md → "One more automatic read: the Athar-matched IP
  // promotion"): a new suspicious Athar verdict on an IP raises its linked forensic events and
  // promotes its linked raw rows. Bounded: only the IOC's own linked ids and a structured re-check of
  // a text query on the IP value; capped; disclosed on the IOC; no AI. These clauses pin each bound.
  const MODULE = "../../src/composition/atharSeverity.ts";
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  const code = (rel: string) =>
    read(rel)
      .split("\n")
      .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
      .join("\n");

  it("reads the super-timeline only by linked id and by one keyed query, and imports nothing AI-related", () => {
    const src = code(MODULE);
    const superCalls = [...new Set([...src.matchAll(/\bstore\.(\w+)\(/g)].map((m) => m[1]))].sort();
    expect(superCalls).toEqual(["get", "query"]);
    // Every query is keyed on the IP value alone.
    for (const [call] of src.matchAll(/store\.query\([^)]*\)/g))
      expect(call).toMatch(
        /^store\.query\(caseId, \{ search: t\.value, offset(: 0)?, limit: (PAGE_ROWS|1) \}\)$/,
      );
    expect(src).toMatch(/store\.get\(caseId, id\)/);
    expect(src).toMatch(/store\.query\(caseId, \{ search: t\.value, offset, limit: PAGE_ROWS \}\)/);
    // A queried row counts only when a structured field links it — never the text match itself.
    expect(src).toMatch(/if \(eventLinksIoc\(r, t\)\) rows\.set/);
    expect(src).not.toMatch(
      /eventBatches|hostEvidence(?:Batches|Page)|scanWindow|queryIndexed|synthesize|resynthesize|analyze\(/,
    );
    for (const [, spec] of read(MODULE).matchAll(/from "([^"]+)"/g))
      expect(spec, `imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
  });

  it("states its caps as named constants", async () => {
    const step = await import("../../src/composition/atharSeverity.js");
    const plan = await import("../../src/analysis/atharRaise.js");
    expect(plan.ATHAR_PROMOTE_MAX).toBe(50);
    expect(plan.ATHAR_LINKED_IDS_MAX).toBe(5_000);
    expect(step.ATHAR_SCAN_ROWS).toBe(5_000);
  });

  it("the enrichment paths that call it never read the super-timeline themselves", () => {
    expect(code("../../src/composition/enrichment.ts")).not.toMatch(/superTimeline/i);
    expect(code("../../src/analysis/atharRaise.ts")).not.toMatch(/superTimeline|SuperTimeline/);
  });

  it("promotes through the new-rows-only path, so a row the case holds keeps its own grade", () => {
    expect(code("../../src/analysis/ingest/timelineImports.ts")).toMatch(
      /NEW_ROWS_ONLY_INTENTS[^;]*"athar",\s*\]\)/s,
    );
  });
});

describe("the served-location fetch promotion is a bounded super-timeline read (#3921)", () => {
  // ARCHITECTURE.md → "The served-location fetch promotion": declaring a served location (analyst)
  // or an import on a case that has one (automatic) promotes the declared host's successful fetches
  // of the Web Data Exposure panel's listed resources at Low. Bounded: one keyed text query per
  // listed resource name, every row re-checked through the panel's path contract; capped per action;
  // what was left is recorded on the location; no AI. These clauses pin each bound.
  const MODULE = "../../src/analysis/servedFetchPromote.ts";
  const PLAN = "../../src/analysis/servedFetchPlan.ts";
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  const code = (rel: string) =>
    read(rel)
      .split("\n")
      .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
      .join("\n");

  it("reads the super-timeline only through a query keyed on a listed resource name", () => {
    const src = code(MODULE);
    const superCalls = [...new Set([...src.matchAll(/\bstore\.(\w+)\(/g)].map((m) => m[1]))];
    expect(superCalls).toEqual(["query"]);
    for (const [call] of src.matchAll(/store\.query\([^)]*\)/g))
      expect(call).toMatch(
        /^store\.query\(caseId, \{ search: term, offset(: 0)?, limit: (PAGE_ROWS|1) \}\)$/,
      );
    // A queried row counts only when the panel's path contract maps it to a listed resource.
    expect(src).toMatch(/const k = fetchedResource\(location, keys, r\);/);
    expect(src).not.toMatch(
      /eventBatches|hostEvidence(?:Batches|Page)|scanWindow|queryIndexed|memoizeScan|synthesize|analyze\(/,
    );
    for (const rel of [MODULE, PLAN])
      for (const [, spec] of read(rel).matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
    expect(code(PLAN)).not.toMatch(/superTimeline|SuperTimeline/);
  });

  it("states its caps as named constants", async () => {
    const plan = await import("../../src/analysis/servedFetchPlan.js");
    expect(plan.SERVED_PROMOTE_MAX).toBe(200);
    expect(plan.SERVED_KEYS_MAX).toBe(100);
    expect(plan.SERVED_SCAN_ROWS).toBe(5_000);
  });

  it("promotes only Info 2xx web rows on the declared host, never a directory request", () => {
    const src = code(PLAN);
    expect(src).toMatch(/row\.severity !== "Info"/);
    expect(src).toMatch(/status < 200 \|\| status > 299/);
    expect(src).toMatch(/!mapped\.ok \|\| mapped\.directory/);
    expect(src).toMatch(/keys\.has\(k\) \? k : null/);
  });

  it("runs on a declaration, and after an access-log import or one that added file evidence under a declared root", async () => {
    const { SERVED_FETCH_IMPORT_KINDS } = await import("../../src/analysis/servedFetchPromote.js");
    expect([...SERVED_FETCH_IMPORT_KINDS]).toEqual(["combinedlog"]);
    // #3931: the import trigger decides from the location list and the import's own added rows,
    // through the panel's own file-evidence test, before any state load or super-timeline read.
    const src = code(MODULE);
    const trigger = src.slice(
      src.indexOf("export async function promoteServedFetchesAfterImport("),
      src.indexOf("export async function promoteServedFetches("),
    );
    expect(trigger).toMatch(/if \(!declared\.length\) return null;/);
    expect(trigger).toMatch(/fileEvidenceUnder\(l, e\) !== null/);
    expect(trigger).toMatch(/if \(!locations\.length\) return null;/);
    expect(trigger).not.toMatch(/stateStore|superTimelineStore|store\.query/);
    // Past the trigger, a case with no location still stops before the state load.
    const unguarded = src.slice(src.indexOf("async function promoteUnguarded("));
    const stop = unguarded.indexOf("if (!locations.length) return null;");
    expect(stop).toBeGreaterThan(0);
    for (const later of ["stateStore.load(", "oneLocation(", "recordFetchPromotion("])
      expect(unguarded.indexOf(later), later).toBeGreaterThan(stop);
    // The ungated entry point has one caller, the declaration route; import tails use the import trigger.
    const callers = {
      "../../src/routes/servedExposure.ts": /promoteServedFetches\(options, req\.params\.id, \{/,
      "../../src/routes/import.ts":
        /promoteServedFetchesAfterImport\(options, caseId, \{ kind, added: settled\?\.addedEvents \}\)/,
      "../../src/routes/importFromHandle.ts":
        /promoteServedFetchesAfterImport\(options, caseId, \{ kind, added: settled\?\.addedEvents \}\)/,
      "../../src/routes/importCommit.ts":
        /promoteServedFetchesAfterImport\(options, caseId, \{ kind, added \}\)/,
      "../../src/composition/importIngest.ts": /promoteServedFetchesAfterImport\(options, caseId, imported\)/,
    };
    for (const [rel, call] of Object.entries(callers)) expect(code(rel), rel).toMatch(call);
    for (const rel of Object.keys(callers).slice(1))
      expect(code(rel), rel).not.toMatch(/promoteServedFetches\(/);
  });

  it("promotes through the new-rows-only path, and its callers never read the store themselves", () => {
    expect(code("../../src/analysis/ingest/timelineImports.ts")).toMatch(
      /NEW_ROWS_ONLY_INTENTS[^;]*"served-location",/s,
    );
    expect(code("../../src/routes/servedExposure.ts")).not.toMatch(/superTimelineStore/);
  });
});

describe("the S3 ransomware-precursor promotion is the one automatic super-timeline read (#2563)", () => {
  // A deliberate exception (ARCHITECTURE.md → "One automatic read: the S3 ransomware-precursor
  // promotion"; user decision 2026-11-11): a CloudTrail recovery check demoted before its access
  // key's privileged change arrived is promoted back at High when the change arrives. Bounded:
  // keyed by access key, the importer-stamped check block and the change time; capped; disclosed;
  // no AI. These clauses pin each bound.
  const MODULE = "../../src/analysis/ingest/cloudPrecursorPromote.ts";
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  const code = (rel: string) =>
    read(rel)
      .split("\n")
      .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
      .join("\n");

  it("reads the super-timeline only through one keyed query, and imports nothing AI-related", () => {
    const src = code(MODULE);
    const superCalls = [...src.matchAll(/\bstore\.(\w+)\(/g)].map((m) => m[1]);
    expect(superCalls).toEqual(["query"]);
    expect(src).toMatch(/store\.query\(caseId, \{ search: key, offset, limit: PAGE_ROWS \}\)/);
    expect(src).not.toMatch(
      /eventBatches|hostEvidence(?:Batches|Page)|scanWindow|queryIndexed|promoteSuperTimeline|memoizeScan/,
    );
    for (const [, spec] of read(MODULE).matchAll(/from "([^"]+)"/g))
      expect(spec, `imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
  });

  it("states its caps as named constants", async () => {
    const m = await import("../../src/analysis/ingest/cloudPrecursorPromote.js");
    expect(m.PRECURSOR_PROMOTE_MAX).toBe(50);
    expect(m.PRECURSOR_KEYS_MAX).toBe(20);
    expect(m.PRECURSOR_SCAN_ROWS).toBe(5_000);
  });

  it("is the only super-timeline read on the import and merge paths", () => {
    // The importers hand the store to the promotion and nothing else reads it; the merge chain and
    // the incremental merge never name the super-timeline at all.
    for (const rel of [
      "../../src/analysis/ingest/cloudAuditImports.ts",
      "../../src/analysis/ingest/cloudStreamImport.ts",
    ]) {
      const src = code(rel);
      expect(src, rel).toMatch(
        /promoteCrossUploadPrecursors\(\s*\{ superTimeline: ctx\.opts\.superTimelineStore,/,
      );
      expect(src, rel).not.toMatch(
        /superTimelineStore[?!]?\.query\(|eventBatches|hostEvidence(?:Batches|Page)|scanWindow|promoteSuperTimeline/,
      );
    }
    for (const rel of [
      "../../src/analysis/stateMerge.ts",
      "../../src/analysis/cloudPrecursorMerge.ts",
      "../../src/analysis/mergeIndex.ts",
      "../../src/analysis/incrementalMerge.ts",
      "../../src/analysis/incrementalMergeRows.ts",
      "../../src/analysis/caseMerge.ts",
      "../../src/analysis/awsPrecursorGrade.ts",
    ])
      expect(code(rel), rel).not.toMatch(/superTimeline|SuperTimeline/);
  });

  it("promotes only later checks by the same key, under the cap, whatever the store returns", async () => {
    const { promoteCrossUploadPrecursors, PRECURSOR_PROMOTE_MAX, withPrecursorRows, emptyPrecursorSeen } =
      await import("../../src/analysis/ingest/cloudPrecursorPromote.js");
    const KEY = "AKIAEXAMPLEBOUNDARY1";
    const env = (key: string, role: "change" | "check", call: string) =>
      ({
        schemaVersion: "1.1.0",
        event: { category: "cloud", type: "api" },
        authentication: { credentialId: key },
        awsPrecursor: { role, call },
      }) as unknown as ForensicEvent["canonical"];
    const check = (id: string, timestamp: string, key = KEY) =>
      ev({ id, timestamp, canonical: env(key, "check", "s3 GetBucketVersioning") });
    const change = ev({
      id: "chg",
      timestamp: "2026-01-01T10:00:00Z",
      canonical: env(KEY, "change", "iam CreateAccessKey"),
    });
    // The store is free to over-return (a text search): other keys, earlier rows, non-check rows.
    const rows = [
      ...Array.from({ length: PRECURSOR_PROMOTE_MAX + 30 }, (_, i) =>
        check(`ok${i}`, `2026-01-01T11:${String(i % 60).padStart(2, "0")}:00Z`),
      ),
      check("otherkey", "2026-01-01T11:00:00Z", "AKIAEXAMPLEOTHERKEY9"),
      check("early", "2026-01-01T09:00:00Z"),
      ev({ id: "notcheck", timestamp: "2026-01-01T11:00:00Z", canonical: env(KEY, "change", "iam X") }),
    ];
    const queries: unknown[] = [];
    const result = await promoteCrossUploadPrecursors(
      {
        superTimeline: {
          query: async (_c, q) => {
            queries.push(q);
            const page = rows.slice(q.offset ?? 0, (q.offset ?? 0) + (q.limit ?? 0));
            return { events: page, total: rows.length, origins: [], hosts: [], labelsAvailable: [] };
          },
        },
        forensic: {
          queryForensicTimeline: async () => ({ entities: [], nextCursor: null, total: 0 }),
          hasForensicEventIds: async () => new Set<string>(),
        },
      },
      "c1",
      withPrecursorRows(emptyPrecursorSeen(), [change]),
    );
    expect(result.events).toHaveLength(PRECURSOR_PROMOTE_MAX);
    expect(result.events.every((e) => e.id.startsWith("ok") && e.severity === "High")).toBe(true);
    // Only the key narrows the read; the "early" row is dropped by the join, not by the query.
    for (const q of queries) {
      expect(Object.keys(q as object).sort()).toEqual(["limit", "offset", "search"]);
      expect(q).toMatchObject({ search: KEY.toLowerCase() });
    }
    expect(result.events.some((e) => e.id === "early" || e.id === "otherkey")).toBe(false);
  });

  it("stops a key's scan at the row cap and says so in the import note", async () => {
    const m = await import("../../src/analysis/ingest/cloudPrecursorPromote.js");
    const KEY = "AKIAEXAMPLEBOUNDARY2";
    const change = ev({
      id: "chg",
      timestamp: "2026-01-01T10:00:00Z",
      canonical: {
        schemaVersion: "1.1.0",
        event: { category: "cloud", type: "api" },
        authentication: { credentialId: KEY },
        awsPrecursor: { role: "change", call: "iam CreateAccessKey" },
      } as unknown as ForensicEvent["canonical"],
    });
    let read = 0;
    const result = await m.promoteCrossUploadPrecursors(
      {
        superTimeline: {
          // An endless store: every page is full of rows that are not checks.
          query: async (_c, q) => {
            read += q.limit ?? 0;
            const events = Array.from({ length: q.limit ?? 0 }, (_, i) => ev({ id: `n${read}-${i}` }));
            return { events, total: 1e9, origins: [], hosts: [], labelsAvailable: [] };
          },
        },
        forensic: {
          queryForensicTimeline: async () => ({ entities: [], nextCursor: null, total: 0 }),
          hasForensicEventIds: async () => new Set<string>(),
        },
      },
      "c1",
      m.withPrecursorRows(m.emptyPrecursorSeen(), [change]),
    );
    expect(read).toBe(m.PRECURSOR_SCAN_ROWS);
    expect(result.scanTruncated).toBe(true);
    expect(m.precursorPromotionNote(result)).toMatch(/stopped after 5000 super-timeline rows/);
  });
});

describe("the Azure traffic analytics threat-flow promotion is a bounded automatic read (#3724)", () => {
  // A deliberate exception (ARCHITECTURE.md → "One automatic read: the Azure traffic analytics threat
  // flow promotion"; user decision on #3724): a flow demoted before the NTAIpDetails file that marks
  // its address arrived is promoted back, Allowed High / Denied Low. Bounded: keyed by the import's own
  // held threat addresses, re-checked on the importer-stamped envelope; capped; disclosed; no AI.
  const MODULE = "../../src/analysis/ingest/azureThreatPromote.ts";
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  const code = (rel: string) =>
    read(rel)
      .split("\n")
      .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
      .join("\n");
  const producer = {
    importer: "azure-traffic-analytics",
    parserVersion: "1",
    mappingVersion: "m",
    ruleVersions: [],
  };
  const flowRow = (id: string, dst: string, importer = "azure-traffic-analytics") =>
    ev({
      id,
      dstIp: dst,
      canonical: {
        schemaVersion: "1.1.0",
        event: { category: "network", type: "flow", action: "allow" },
        network: { source: { address: "10.0.0.4" }, destination: { address: dst } },
        azureThreatFlow: { allowed: true },
        producer: { ...producer, importer },
      } as unknown as ForensicEvent["canonical"],
    });
  const threatRow = (ip: string) =>
    ev({
      canonical: {
        schemaVersion: "1.1.0",
        event: { category: "network", type: "indicator" },
        azureThreatIntel: { ip, label: "C2 (traffic analytics threat intelligence)" },
        producer,
      } as unknown as ForensicEvent["canonical"],
    });

  it("reads the super-timeline only through the prefiltered batch reader keyed by the address, and imports nothing AI-related", () => {
    const src = code(MODULE);
    expect([...src.matchAll(/\bstore\.(\w+)\(/g)].map((m) => m[1])).toEqual(["eventBatchesWithText"]);
    expect(src).toMatch(/store\.eventBatchesWithText\(caseId, ip\)/);
    expect(src).not.toMatch(
      /eventBatches\(|hostEvidence(?:Batches|Page)|\.query\(|scanWindow|queryIndexed|promoteSuperTimeline|memoizeScan/,
    );
    for (const [, spec] of read(MODULE).matchAll(/from "([^"]+)"/g))
      expect(spec, `imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
  });

  it("states its caps as named constants", async () => {
    const m = await import("../../src/analysis/ingest/azureThreatPromote.js");
    expect(m.THREAT_PROMOTE_MAX).toBe(200);
    expect(m.THREAT_IPS_MAX).toBe(50);
    expect(m.THREAT_SCAN_ROWS).toBe(5_000);
  });

  it("the importer hands the store to the promotion and reads nothing else; the seed and the merge pass never name it", () => {
    const imp = code("../../src/analysis/ingest/azureTrafficImports.ts");
    expect(imp).toMatch(/promoteThreatFlows\(\s*\{ superTimeline: ctx\.opts\.superTimelineStore,/);
    expect(imp).not.toMatch(
      /superTimelineStore[?!]?\.\w+\(|eventBatches|hostEvidence(?:Batches|Page)|scanWindow|promoteSuperTimeline/,
    );
    for (const rel of [
      "../../src/analysis/ingest/azureThreatSeed.ts",
      "../../src/analysis/azureThreatMerge.ts",
      "../../src/analysis/azureTrafficAnalytics.ts",
    ])
      expect(code(rel), rel).not.toMatch(/superTimeline|SuperTimeline/);
  });

  it("promotes only open flows of the importer with that exact address, under the cap, whatever the store returns", async () => {
    const m = await import("../../src/analysis/ingest/azureThreatPromote.js");
    const IP = "203.0.113.90";
    const rows = [
      ...Array.from({ length: m.THREAT_PROMOTE_MAX + 30 }, (_, i) => flowRow(`ok${i}`, IP)),
      flowRow("near", "203.0.113.9"), // the text search over-returns a neighbour
      flowRow("other", IP, "azure-vnet-flow"), // another importer's flow
      ev({ id: "plain", dstIp: IP }), // no envelope
    ];
    const terms: string[] = [];
    const result = await m.promoteThreatFlows(
      {
        superTimeline: {
          eventBatchesWithText: async function* (_c: string, term: string) {
            terms.push(term);
            for (let i = 0; i < rows.length; i += 100) yield rows.slice(i, i + 100);
          },
        },
        forensic: { hasForensicEventIds: async () => new Set<string>() },
      },
      "c1",
      [threatRow(IP), threatRow("not-an-ip")],
    );
    expect(result.events).toHaveLength(m.THREAT_PROMOTE_MAX);
    expect(result.events.every((e) => e.id.startsWith("ok") && e.severity === "High")).toBe(true);
    expect(terms).toEqual([IP]); // only the IP-shaped address is looked up
    expect(m.threatPromotionNote(result)).toMatch(/30 more not promoted \(cap 200/);
  });

  it("stops an address's scan at the row cap and says so in the import note", async () => {
    const m = await import("../../src/analysis/ingest/azureThreatPromote.js");
    let read = 0;
    const result = await m.promoteThreatFlows(
      {
        superTimeline: {
          // An endless store: every batch is full of rows that are not flows.
          eventBatchesWithText: async function* () {
            for (;;) {
              read += 500;
              yield Array.from({ length: 500 }, (_, i) => ev({ id: `n${read}-${i}` }));
            }
          },
        },
        forensic: { hasForensicEventIds: async () => new Set<string>() },
      },
      "c1",
      [threatRow("203.0.113.90")],
    );
    expect(read).toBe(m.THREAT_SCAN_ROWS + 500); // it stops in the first batch past the cap
    expect(result.scanTruncated).toBe(true);
    expect(m.threatPromotionNote(result)).toMatch(/stopped after 5000 super-timeline rows/);
  });
});

describe("Watson's forensic lookup reads the forensic timeline only (Task 11)", () => {
  // Watson may ask for more events than its packet carries. The forensic lookup selects from the
  // scoped forensic timeline its round already loads, never the raw record or any store behind it.
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("has no path to the super-timeline store in the forensic lookup files", () => {
    for (const rel of [
      "timelineLookup.ts",
      "lookupSchema.ts",
      "requestBuild.ts",
      "roundContext.ts",
      "round.ts",
    ]) {
      expect(read(`../../src/analysis/ai/watson/${rel}`), rel).not.toMatch(
        /superTimelineStore|SuperTimelineStore|superTimeline\.js|rawEvents/,
      );
    }
  });

  it("an event id that lives only in the raw record is never returned", async () => {
    const { selectLookupEvents } = await import("../../src/analysis/ai/watson/timelineLookup.js");
    const forensic = [ev({ id: "e1", description: "graded row", severity: "High" })];
    const state = { ...emptyState("c1"), forensicTimeline: forensic };
    expect(selectLookupEvents(forensic, state, { eventIds: ["e1", "rawonly"] }).map((e) => e.id)).toEqual([
      "e1",
    ]);
  });
});

describe("Watson's super-timeline search is a documented exception (phase 4)", () => {
  const watsonDir = fileURLToPath(new URL("../../src/analysis/ai/watson", import.meta.url));
  const listTs = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
      d.isDirectory() ? listTs(join(dir, d.name)) : d.name.endsWith(".ts") ? [join(dir, d.name)] : [],
    );

  it("only superTimelineSearch.ts reads the store, and only through query and meta", () => {
    const others = listTs(watsonDir).filter((f) => !f.endsWith("superTimelineSearch.ts"));
    expect(others.length).toBeGreaterThan(10);
    for (const f of others) {
      expect(readFileSync(f, "utf8"), f).not.toMatch(
        /\.reader\.|scanWindow|eventBatches|hostEvidence(?:Batches|Page)|collect\(|memoizeScan|queryIndexed|SuperTimelineStore|superTimelineStore/,
      );
      // No direct store call either: the round passes the reader to the search, it never calls it.
      expect(readFileSync(f, "utf8"), f).not.toMatch(
        /\.\s*(?:query|meta)\s*\(|\[\s*["'`](?:query|meta)["'`]\s*\]|\{\s*(?:query|meta)\b[^}]*\}\s*=/,
      );
    }
    const src = readFileSync(join(watsonDir, "superTimelineSearch.ts"), "utf8");
    expect(src).not.toMatch(
      /scanWindow|eventBatches|hostEvidence(?:Batches|Page)|\.collect\(|memoizeScan|queryIndexed|reader\.get\(/,
    );
    // Coarse static check: the SET of reader methods, so a legitimate second reader.query( call
    // (a host with aliases runs several) is not a failure. The spy tests below do the real work.
    expect([...new Set(src.match(/reader\.(\w+)\(/g))].sort()).toEqual(["reader.meta(", "reader.query("]);
  });

  it("the tool files and converseRestored.ts have no direct store access", () => {
    const aiDir = fileURLToPath(new URL("../../src/analysis/ai", import.meta.url));
    const files = [
      ...["toolDispatch.ts", "toolLoop.ts", "toolSpecs.ts"].map((f) => join(watsonDir, f)),
      join(aiDir, "converseRestored.ts"),
    ];
    for (const f of files) {
      const text = readFileSync(f, "utf8");
      expect(text, f).not.toMatch(
        /\.reader\.|scanWindow|eventBatches|hostEvidence(?:Batches|Page)|collect\(|memoizeScan|queryIndexed|SuperTimelineStore|superTimelineStore/,
      );
      expect(text, f).not.toMatch(/\.\s*(?:query|meta)\s*\(/);
    }
  });

  it("toolDispatch.ts reaches the raw record only through searchSuperTimeline and ctx.rawSearch", () => {
    const text = readFileSync(join(watsonDir, "toolDispatch.ts"), "utf8");
    expect(text.match(/searchSuperTimeline\(/g)).toHaveLength(1);
    expect(text).toMatch(/ctx\.rawSearch/);
  });
});

describe("Watson's super-timeline search is targeted, bounded and promotes only what it cites", () => {
  // The bound is pinned in two parts: the constants here, and the limit/countCeiling the store is
  // actually called with in the next test.
  it("a search with no narrowing field is refused, and the bound constants are fixed", async () => {
    const { parseLookup } = await import("../../src/analysis/ai/watson/lookupSchema.js");
    const s = await import("../../src/analysis/ai/watson/superTimelineSearch.js");
    expect(parseLookup({ source: "supertimeline" })).toMatchObject({ ok: false });
    expect(parseLookup({ source: "supertimeline", text: "ab" })).toMatchObject({ ok: false });
    expect(parseLookup({ source: "supertimeline", text: "rclone" })).toMatchObject({ ok: true });
    expect(s.WATSON_SUPER_MAX_ROWS).toBe(100);
    expect(s.WATSON_SUPER_MAX_CHARS).toBe(20_000);
    expect(s.WATSON_SUPER_SCAN_ROWS).toBe(5_000);
  });

  it("the store is queried with the 5,000-row return-and-count bound", async () => {
    const f = await import("./watson/superPromoteFixtures.js");
    const { runWatsonRound } = await import("../../src/analysis/ai/watson/round.js");
    const h = await f.harness([f.reply(f.superLookup()), f.reply(f.answer(["raw1"]))]);
    const calls: Array<{ limit?: number; countCeiling?: number }> = [];
    const rs = h.ctx.rawSearch!;
    const ctx = {
      ...h.ctx,
      rawSearch: {
        ...rs,
        reader: {
          meta: (id: string) => rs.reader.meta(id),
          query: (id: string, q: { limit?: number; countCeiling?: number }) => {
            calls.push(q);
            return rs.reader.query(id, q);
          },
        },
      },
    };
    await runWatsonRound(ctx, f.CASE, { text: "any rclone?", source: "dashboard" });
    expect(calls.length).toBeGreaterThan(0);
    for (const q of calls) expect([q.limit, q.countCeiling]).toEqual([5000, 5000]);
  });

  it("a reaction round never searches the super-timeline (the door rule)", async () => {
    const f = await import("./watson/superPromoteFixtures.js");
    const { runWatsonRound } = await import("../../src/analysis/ai/watson/round.js");
    const h = await f.harness([f.reply(f.superLookup()), f.reply(f.answer(["raw1"]))]);
    const touched: string[] = [];
    const rs = h.ctx.rawSearch!;
    const ctx = {
      ...h.ctx,
      rawSearch: {
        ...rs,
        reader: {
          meta: (id: string) => (touched.push("meta"), rs.reader.meta(id)),
          query: (id: string, q: never) => (touched.push("query"), rs.reader.query(id, q)),
        },
      },
    };
    await runWatsonRound(ctx, f.CASE, { text: "", reaction: true });
    expect(touched).toEqual([]);
    expect(await h.row("raw1")).toBeUndefined();
  });

  it("a cited raw row is promoted before the turn is saved; a shown-but-uncited row is not", async () => {
    const f = await import("./watson/superPromoteFixtures.js");
    const h = await f.harness([f.reply(f.superLookup()), f.reply(f.answer(["raw1"]))]);
    await h.run();
    expect((await h.row("raw1"))?.promotedAt).toBeTruthy();
    expect(await h.row("raw2")).toBeUndefined();
  });

  it("a cited id the search never showed is dropped, never fetched", async () => {
    const f = await import("./watson/superPromoteFixtures.js");
    const h = await f.harness([f.reply(f.superLookup()), f.reply(f.answer(["raw1", "raw9"]))], {
      raw: [f.raw("raw1"), f.raw("raw9", { description: "quiet raw row" })],
    });
    const chat = await h.run();
    expect(f.lastWatsonTurn(chat).answer?.relatedEventIds).toEqual(["raw1"]);
    expect(await h.row("raw9")).toBeUndefined();
  });
});

describe("Watson's tool-mode searches stay bounded per call and per question", () => {
  const tools = async () => {
    const t = await import("./watson/roundToolsFixtures.js");
    const f = await import("./watson/superPromoteFixtures.js");
    const { runWatsonRound } = await import("../../src/analysis/ai/watson/round.js");
    return { ...t, raw: f.raw, answer: f.answer, runWatsonRound };
  };
  /** Records the name of every reader method a round calls. */
  const spy = (reader: object) => {
    const touched: string[] = [];
    const proxy = new Proxy(reader, {
      get(target, prop) {
        const v = Reflect.get(target, prop);
        if (typeof prop === "string" && typeof v === "function") touched.push(prop);
        return v;
      },
    });
    return { touched, proxy };
  };

  it("a real tool-mode round calls reader.query and reader.meta and no other reader method", async () => {
    const t = await tools();
    const p = new t.Scripted([
      t.calls(t.superSearch({ text: "rclone" })),
      t.final(t.reply(t.answer(["raw1"]))),
    ]);
    const h = await t.toolHarness(p, { maxToolCalls: 4 });
    const s = spy(h.ctx.rawSearch!.reader);
    const ctx = { ...h.ctx, rawSearch: { ...h.ctx.rawSearch!, reader: s.proxy as never } };
    await t.runWatsonRound(ctx, "c1", { text: "any rclone?", source: "dashboard" });
    expect(s.touched.length).toBeGreaterThan(0);
    expect(new Set(s.touched)).toEqual(new Set(["query", "meta"]));
  });

  it("with a cap of 4 a reaction round makes no reader.query call", async () => {
    const t = await tools();
    const p = new t.Scripted([]);
    const h = await t.toolHarness(p, { maxToolCalls: 4 });
    const s = spy(h.ctx.rawSearch!.reader);
    await h.ctx.chatStore.update("c1", (c) => ({
      ...c,
      pendingCaseEvents: [{ kind: "notebook" as const, text: "n", at: new Date().toISOString() }],
    }));
    const ctx = { ...h.ctx, rawSearch: { ...h.ctx.rawSearch!, reader: s.proxy as never } };
    await t.runWatsonRound(ctx, "c1", { text: "", reaction: true });
    expect(s.touched).not.toContain("query");
  });

  it("with a cap of 10 and only super searches, at most 2 x 100 = 200 raw rows reach the model", async () => {
    const t = await tools();
    const s = await import("../../src/analysis/ai/watson/superTimelineSearch.js");
    const tm = await import("../../src/analysis/ai/watson/toolMode.js");
    expect(tm.WATSON_MAX_SUPER_SEARCHES * s.WATSON_SUPER_MAX_ROWS).toBe(200);
    const rows = Array.from({ length: 250 }, (_, i) => t.raw(`bulk${i}`));
    const p = new t.Scripted([
      t.calls(t.superSearch({ text: "rclone" })),
      t.calls(t.superSearch({ text: "rclone copy" })),
      t.calls(t.superSearch({ text: "rclone bulk" })),
      t.calls(t.superSearch({ text: "copy bulk" })),
      t.final(),
    ]);
    const h = await t.toolHarness(p, { maxToolCalls: 10, raw: rows });
    const { outcome } = await t.loopOutcome(h.ctx);
    const lookups = outcome.lookups ?? [];
    expect(lookups).toHaveLength(tm.WATSON_MAX_SUPER_SEARCHES);
    for (const l of lookups) expect(l.shown).toBeLessThanOrEqual(s.WATSON_SUPER_MAX_ROWS);
    const total = lookups.reduce((n, l) => n + l.shown, 0);
    expect(total).toBeGreaterThan(s.WATSON_SUPER_MAX_ROWS);
    expect(total).toBeLessThanOrEqual(200);
    expect(outcome.superCapHit).toBe(true);
  });
});

describe("the deep pass never touches the raw record", () => {
  it("never calls the super-timeline store", async () => {
    const h = await harness([ev({ id: "raw1" })]);
    const { stateStore, superTimelineStore } = h;
    const provider = new CapturingProvider("");
    provider.analyze = async (req) => ({
      rawText: /ONE SLICE/i.test(req.systemPrompt)
        ? JSON.stringify({
            observations: [{ summary: "s", hosts: [], eventIds: ["e1"], whyItMatters: "w" }],
          })
        : JSON.stringify({
            findings: [],
            iocs: [],
            mitreTechniques: [],
            attackerPath: "",
            summary: "done",
            forensicEvents: [],
            threadsOpened: [],
            threadsClosed: [],
            timelineNote: "deep pass",
          }),
    });
    const pipeline = new AnalysisPipeline({
      provider,
      synthesisProvider: provider,
      stateStore,
      superTimelineStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [
        ev({
          id: "e1",
          severity: "High",
          description: "graded row",
          mitreTechniques: [],
          relatedFindingIds: [],
          sourceScreenshots: [],
        }),
      ],
    });
    const names = Object.getOwnPropertyNames(SuperTimelineStore.prototype).filter(
      (n) =>
        n !== "constructor" &&
        typeof (superTimelineStore as never as Record<string, unknown>)[n] === "function",
    );
    expect(names.length).toBeGreaterThan(3);
    const spies = names.map((n) => vi.spyOn(superTimelineStore as never, n));
    // No catch: if the deep pass cannot run, this test fails instead of passing vacuously.
    const result = await pipeline.deepPass("c1", { minSeverity: "High" });
    expect(result.events).toBe(1);
    for (const [i, spy] of spies.entries()) expect(spy, names[i]).not.toHaveBeenCalled();
  });

  it("has no path to the super-timeline store in its run module", () => {
    const src = readFileSync(
      fileURLToPath(new URL("../../src/analysis/ai/deepPassRun.ts", import.meta.url)),
      "utf8",
    );
    expect(src).not.toMatch(/superTimelineStore|SuperTimelineStore/);
  });
});

describe("the Data leaving rollup reads the raw record but feeds no AI (#3235)", () => {
  // An analyst-facing panel and report section: byte counters live mostly on Info rows in the
  // super-timeline, so the rollup reads them there, like the Host Scope ledger. No model may read
  // what it returns, and it writes nothing back.
  const MODULES = [
    "../../src/analysis/dataLeavingLoad.ts",
    "../../src/analysis/dataLeaving.ts",
    "../../src/analysis/dataLeavingRows.ts",
    "../../src/analysis/dataLeavingHosts.ts",
    "../../src/routes/dataLeaving.ts",
    "../../src/reports/dataLeavingSection.ts",
  ];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");
  const listTs = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
      d.isDirectory() ? listTs(join(dir, d.name)) : d.name.endsWith(".ts") ? [join(dir, d.name)] : [],
    );

  it("imports nothing AI-related and starts no synthesis", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      const specs = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1]);
      expect(specs.length, rel).toBeGreaterThan(0);
      for (const spec of specs)
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev|watson/i);
      expect(src, rel).not.toMatch(/resynthesizeInBackground|\.synthesize\(|promoteSuperTimeline\(/);
    }
  });

  it("writes nothing and promotes nothing", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      expect(src, rel).not.toMatch(/\.save\(|\.append\(|\.promote|logActivity|markConclusionsOutOfDate/);
      expect(src, rel).not.toMatch(/promotedAt\s*[:=](?!=)/);
    }
  });

  it("touches the raw record only through the shared scan, the batch reader and its eviction count", () => {
    const src = read("../../src/analysis/dataLeavingLoad.ts");
    const calls = new Set([...src.matchAll(/(?:superTimeline|source)[?!]?\.(\w+)\(/g)].map((m) => m[1]));
    expect([...calls].sort()).toEqual(["eventBatches", "memoizeScan", "meta"]);
    // The route only hands the store to the loader; it calls nothing on it.
    expect(read("../../src/routes/dataLeaving.ts")).not.toMatch(/superTimelineStore[?!]?\.\w+\(/);
    for (const rel of MODULES.filter((m) => !/dataLeavingLoad\.ts|routes\/dataLeaving\.ts/.test(m)))
      expect(read(rel), rel).not.toMatch(
        /superTimeline|SuperTimeline|eventBatches|hostEvidence(?:Batches|Page)|memoizeScan/,
      );
  });

  it("is never imported by an AI module", () => {
    const aiDir = fileURLToPath(new URL("../../src/analysis/ai", import.meta.url));
    const analysisDir = fileURLToPath(new URL("../../src/analysis", import.meta.url));
    const files = [
      ...listTs(aiDir),
      ...readdirSync(analysisDir)
        .filter((f) => /^(pipeline|synth|prompt|deepPass)/i.test(f) && f.endsWith(".ts"))
        .map((f) => join(analysisDir, f)),
    ];
    expect(files.length).toBeGreaterThan(10);
    for (const f of files) expect(readFileSync(f, "utf8"), f).not.toMatch(/dataLeaving|transferVolume/);
  });
});

describe("the old-import overlap notice reads the raw record for analyst text only (#3294)", () => {
  // An import note says when a new FortiGate / PAN-OS / ASA / syslog / Zeek conn import overlaps one made
  // before duplicate tracking. Finding those legacy rows means scanning the super-timeline, which is
  // allowed because the result is one sentence a person reads: no model, prompt or synthesis sees it,
  // and nothing it reads is promoted or written anywhere. The read is bounded by the import's own span.
  const MODULE = "../../src/analysis/ingest/logOverlapNotice.ts";
  const src = () => readFileSync(fileURLToPath(new URL(MODULE, import.meta.url)), "utf8");

  it("imports nothing AI-related and starts no synthesis", () => {
    const specs = [...src().matchAll(/from "([^"]+)"/g)].map((m) => m[1]);
    expect(specs.length).toBeGreaterThan(0);
    for (const spec of specs) expect(spec).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
    expect(src()).not.toMatch(/resynthesizeInBackground|\.synthesize\(|promoteSuperTimeline\(/);
  });

  it("reads the super-timeline through a time-bounded indexed query only, and writes nothing", () => {
    expect(src()).not.toMatch(/superTimelineStore[?!]?\.\w+\(/);
    const calls = [...src().matchAll(/\bstore\.(\w+)\(/g)].map((m) => m[1]);
    expect(calls).toEqual(["queryIndexed"]);
    expect(src()).toMatch(/store\.queryIndexed\(caseId, \{\s*from,\s*to,/);
    expect(src()).not.toMatch(/\.save\(|\.append\(|\.promote|logActivity/);
  });
});

describe("the login and TLS graphs read the raw record for analyst views only (#3507)", () => {
  // Both graphs are analyst-facing reads of the super-timeline: no model, prompt or synthesis sees
  // them, and nothing they read is promoted or written. #3507 reuses their scans through the store's
  // scan memo and reads one login edge through a host prefilter; neither widens who reads the store.
  const MODULES = [
    "../../src/analysis/loginGraphLoad.ts",
    "../../src/analysis/loginGraph.ts",
    "../../src/analysis/tlsCaseGraph.ts",
    "../../src/routes/analysisGraph.ts",
    "../../src/routes/tlsGraph.ts",
  ];
  const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("imports nothing AI-related, starts no synthesis, and writes or promotes nothing", () => {
    for (const rel of MODULES) {
      const src = read(rel);
      for (const spec of [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1]))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev|watson/i);
      expect(src, rel).not.toMatch(/resynthesizeInBackground|\.synthesize\(|promoteSuperTimeline\(/);
      expect(src, rel).not.toMatch(/superTimelineStore[?!]?\.(append|promote|save)\w*\(/);
    }
  });

  it("the login loader reaches the store only through the shared scan and the batch readers", () => {
    const src = read("../../src/analysis/loginGraphLoad.ts");
    const calls = new Set([...src.matchAll(/source[?!]?\.(\w+)\(/g)].map((m) => m[1]));
    expect([...calls].sort()).toEqual(["eventBatches", "eventBatchesWithText", "memoizeScan"]);
  });

  it("no AI module calls the new prefiltered batch reader", () => {
    const aiDir = fileURLToPath(new URL("../../src/analysis/ai", import.meta.url));
    const listTs = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
        d.isDirectory() ? listTs(join(dir, d.name)) : d.name.endsWith(".ts") ? [join(dir, d.name)] : [],
      );
    const files = listTs(aiDir);
    expect(files.length).toBeGreaterThan(10);
    for (const f of files)
      expect(readFileSync(f, "utf8"), f).not.toMatch(/eventBatchesWithText|loginGraphLoad/);
  });
});

describe("the count before an attacker label reads the raw record for the analyst only (#4029)", () => {
  // protects=one bounded reader, no writer, no AI; fails_when=the grading modules read the raw record, or
  // the count promotes, saves or reaches a model; no_claim=plain text: the numbers themselves
  // (attackerImpactRoute.test.ts)
  const code = (rel: string) =>
    readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8")
      .split("\n")
      .filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line))
      .join("\n");
  const COUNT = "../../src/analysis/attackerAddressImpact.ts";
  const ROUTE = "../../src/routes/attackerImpactRoute.ts";

  it("is the only part of the feature that reads it, through one capped text-narrowed scan", async () => {
    for (const name of ["attackerAddressSync", "attackerAddressRaise", "attackerRaiseMerge"])
      expect(code(`../../src/analysis/${name}.ts`), name).not.toMatch(/superTimeline|superRows/i);
    const calls = [...code(ROUTE).matchAll(/superTimelineStore\.(\w+)\(/g)].map((m) => m[1]);
    expect(calls).toEqual(["eventBatchesWithText"]);
    expect(code(COUNT)).toMatch(/read >= IMPACT_SUPER_ROWS/);
    expect((await import("../../src/analysis/attackerAddressImpact.js")).IMPACT_SUPER_ROWS).toBe(2000);
    expect(code(COUNT)).toMatch(/AbortSignal\.timeout\(IMPACT_SUPER_MS\)/);
  });

  it("promotes nothing, writes nothing and reaches no model", () => {
    for (const rel of [COUNT, ROUTE]) {
      const src = code(rel);
      expect(src, rel).not.toMatch(/promote|\.save\(|updateForensicRows|deleteForensicRows|appendForensic/);
      for (const [, spec] of src.matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev|pipeline/i);
    }
  });
});

describe("the indicator list check reads the raw record for the analyst only (#4385)", () => {
  const source = (name: string): string =>
    readFileSync(fileURLToPath(new URL(`../../src/${name}`, import.meta.url)), "utf8");
  const FILES = [
    "analysis/indicatorCheckRun.ts",
    "analysis/indicatorCheckScan.ts",
    "analysis/indicatorCheckStale.ts",
    "analysis/indicatorCheckStamp.ts",
    "analysis/indicatorMatcher.ts",
    "routes/indicatorCheck.ts",
    "routes/indicatorCheckJob.ts",
  ];

  it("calls only the super-timeline's page, meta and by-id reads", () => {
    for (const file of FILES) {
      const calls = [...source(file).matchAll(/superTimelineStore\??\.(\w+)\(/g)].map((m) => m[1]);
      for (const call of calls) expect(["eventBatches", "meta", "getMany"]).toContain(call);
    }
  });

  it("imports no AI module and promotes nothing", () => {
    for (const file of FILES) {
      const text = source(file);
      expect(text).not.toMatch(/from "[^"]*(?:\/ai\/|providers\/|pipeline)/);
      expect(text).not.toMatch(/promoteSuperTimeline\(|synthesize\(|\.append\(/);
    }
  });

  it("keeps the checked list out of synthesis and Watson", () => {
    const root = fileURLToPath(new URL("../../src/analysis/ai", import.meta.url));
    const readers = readdirSync(root, { recursive: true, encoding: "utf8" })
      .filter((f) => f.endsWith(".ts"))
      .filter((f) => source(`analysis/ai/${f}`).includes("indicatorCheck"));
    expect(readers).toEqual([]);
  });
});

describe("the host-scope scan's slim reader has one caller", () => {
  it("is read by the store alone, and only the scope ledger asks the store for it", () => {
    const root = fileURLToPath(new URL("../../src", import.meta.url));
    const files = readdirSync(root, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    const naming = (re: RegExp): string[] =>
      files
        .filter((f) => re.test(readFileSync(join(root, f), "utf8")))
        .map((f) => f.replaceAll("\\", "/"))
        .sort();
    expect(naming(/hostEvidencePages|hostEvidenceBatches/)).toEqual([
      "analysis/superTimelineHostScan.ts",
      "analysis/superTimelineStore.ts",
    ]);
    expect(naming(/rows: "hostEvidence"/)).toEqual(["analysis/hostScopeLoad.ts"]);
  });
});

describe("ordered hunts stay an analyst-only read (#4387)", () => {
  const source = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

  it("no AI module imports the ordered-hunt run or matcher", () => {
    const dir = fileURLToPath(new URL("../../src/analysis/ai", import.meta.url));
    const files = readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      expect(source(`../../src/analysis/ai/${file}`), file).not.toMatch(/huntSequence|huntQueryExecutor/);
    }
  });

  it("the ordered-hunt modules promote nothing and import nothing AI-related", () => {
    for (const rel of ["../../src/analysis/huntSequenceRun.ts", "../../src/analysis/huntSequenceMatch.ts"]) {
      const src = source(rel);
      for (const [, spec] of src.matchAll(/from "([^"]+)"/g))
        expect(spec, `${rel} imports ${spec}`).not.toMatch(/\/ai\/|providers?\/|prompt|synth|jev/i);
      expect(src, rel).not.toMatch(/promoteSuperTimeline\(|promotedAt\s*[:=](?!=)/);
    }
  });
});
