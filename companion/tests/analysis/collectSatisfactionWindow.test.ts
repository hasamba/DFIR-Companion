import { describe, it, expect } from "vitest";
import {
  openCollectTargets,
  detectSatisfiedCollections,
  buildSatisfiedCollectionsBlock,
  stampCollectDirectives,
} from "../../src/analysis/collectSatisfaction.js";
import { mergeDelta, type WindowContext } from "../../src/analysis/stateMerge.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

function ev(p: Partial<ForensicEvent>): ForensicEvent {
  return {
    id: p.id ?? "1e1",
    timestamp: "2026-11-02T08:00:00Z",
    description: p.description ?? "",
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

const MAILBOX = {
  host: "alice@example.test",
  logSource: "mailbox rules",
  windowStart: "2026-11-02T08:00:00.000Z",
  windowEnd: "2026-11-02T18:00:00.000Z",
  issuedAfterImportSeq: 1,
};

function caseWith(collect: InvestigationState["keyQuestions"][number]["collect"]): InvestigationState {
  const s = emptyState("c1");
  s.keyQuestions = [
    {
      id: "q_mail",
      question: "Did the attacker create a mailbox rule?",
      status: "unknown",
      answer: "",
      pointer: "",
      collect,
    },
  ];
  return s;
}

const rule = (id: string, ts: string): ForensicEvent =>
  ev({ id, timestamp: ts, description: `New-InboxRule by alice@example.test`, sources: ["Microsoft 365"] });

describe("windowed collect satisfaction (#3231)", () => {
  it("an export ending at 16:00 does not satisfy an 08:00–18:00 request and names the missing two hours", () => {
    const got = detectSatisfiedCollections(caseWith(MAILBOX), [
      rule("2e1", "2026-11-02T08:00:00Z"),
      rule("2e2", "2026-11-02T16:00:00Z"),
    ]);
    expect(got).toHaveLength(1);
    expect(got[0].missing).toEqual([{ from: "2026-11-02T16:00:00.000Z", to: "2026-11-02T18:00:00.000Z" }]);
    const block = buildSatisfiedCollectionsBlock(got);
    expect(block).toContain("PARTLY COVERED");
    expect(block).toContain("16:00–18:00 UTC still missing");
    expect(block).not.toContain("SATISFIED COLLECTIONS");
  });

  it("an export covering the whole window satisfies it", () => {
    const got = detectSatisfiedCollections(caseWith(MAILBOX), [
      rule("2e1", "2026-11-02T08:00:00Z"),
      rule("2e2", "2026-11-02T18:00:00Z"),
    ]);
    expect(got[0].missing).toBeUndefined();
    expect(buildSatisfiedCollectionsBlock(got)).toContain("SATISFIED COLLECTIONS");
  });

  it("a mailbox target matches the account in the event text, not another account", () => {
    const other = ev({
      id: "2e3",
      description: "New-InboxRule by bob@example.test",
      sources: ["Microsoft 365"],
    });
    expect(
      detectSatisfiedCollections(caseWith({ ...MAILBOX, windowStart: undefined, windowEnd: undefined }), [
        other,
      ]),
    ).toEqual([]);
  });

  it("a request with no window keeps the old any-later-import rule", () => {
    const got = detectSatisfiedCollections(
      caseWith({ host: "alice@example.test", logSource: "mailbox rules", issuedAfterImportSeq: 1 }),
      [rule("2e1", "2026-11-02T09:00:00Z")],
    );
    expect(got).toHaveLength(1);
    expect(got[0].missing).toBeUndefined();
  });

  it("two requests for the same source on different days stay two targets", () => {
    const s = caseWith(MAILBOX);
    s.keyQuestions.push({
      id: "q_mail2",
      question: "Was a rule created the next day?",
      status: "unknown",
      answer: "",
      pointer: "",
      collect: { ...MAILBOX, windowStart: "2026-11-03T08:00:00.000Z", windowEnd: "2026-11-03T18:00:00.000Z" },
    });
    const targets = openCollectTargets(s);
    expect(targets).toHaveLength(2);
    expect(new Set(targets.map((t) => t.requestKey)).size).toBe(2);
  });
});

describe("stampCollectDirectives carries the original window (#3231)", () => {
  it("a re-emit that shrinks the window to a short export keeps the original", () => {
    const prev = caseWith(MAILBOX);
    const next = caseWith({
      host: MAILBOX.host,
      logSource: MAILBOX.logSource,
      windowStart: MAILBOX.windowStart,
      windowEnd: "2026-11-02T16:00:00.000Z",
    });
    const out = stampCollectDirectives(next, prev);
    expect(out.keyQuestions[0].collect).toMatchObject({
      windowStart: MAILBOX.windowStart,
      windowEnd: MAILBOX.windowEnd,
      issuedAfterImportSeq: 1,
    });
  });
  it("a re-emit that drops the window keeps the original", () => {
    const out = stampCollectDirectives(
      caseWith({ host: MAILBOX.host, logSource: MAILBOX.logSource }),
      caseWith(MAILBOX),
    );
    expect(out.keyQuestions[0].collect).toMatchObject({
      windowStart: MAILBOX.windowStart,
      windowEnd: MAILBOX.windowEnd,
    });
  });
});

describe("the model's window survives the merge (#3231)", () => {
  const ctx: WindowContext = {
    windowSequence: -1,
    timestamp: "2026-11-11T10:00:00.000Z",
    sourceScreenshots: [],
  };
  it("keeps a valid window and drops an invalid one but keeps the directive", () => {
    const base = emptyState("c1");
    const merged = mergeDelta(
      base,
      deltaSchema.parse({
        findings: [],
        iocs: [],
        forensicTimeline: [],
        attackerPath: "",
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "",
        keyQuestions: [
          {
            id: "q1",
            question: "Q1?",
            status: "unknown",
            answer: "",
            pointer: "",
            collect: {
              host: "DC01",
              logSource: "Security.evtx",
              windowStart: "2026-11-02T08:00:00Z",
              windowEnd: "2026-11-02T18:00:00Z",
            },
          },
          {
            id: "q2",
            question: "Q2?",
            status: "unknown",
            answer: "",
            pointer: "",
            collect: {
              host: "DC01",
              logSource: "Sysmon",
              windowStart: "soon",
              windowEnd: "2026-11-02T18:00:00Z",
            },
          },
        ],
      }),
      ctx,
    );
    const q1 = merged.keyQuestions.find((q) => q.id === "q1")!;
    const q2 = merged.keyQuestions.find((q) => q.id === "q2")!;
    expect(q1.collect).toMatchObject({
      windowStart: "2026-11-02T08:00:00.000Z",
      windowEnd: "2026-11-02T18:00:00.000Z",
    });
    expect(q2.collect).toEqual({ host: "DC01", logSource: "Sysmon" });
  });
});

describe("dedicated-importer event ids count as later imports (#3231)", () => {
  it("reads the import sequence from a letter-prefixed id like the M365 importer writes", async () => {
    const { eventImportSeq, highestImportSeq } = await import("../../src/analysis/collectSatisfaction.js");
    expect(eventImportSeq("m12e4")).toBe(12);
    expect(eventImportSeq("v3e1")).toBe(3);
    expect(eventImportSeq("12e4")).toBe(12);
    expect(eventImportSeq("ccabc12345p3e1")).toBeUndefined(); // a collection page id has no case sequence
    expect(eventImportSeq("e3")).toBeUndefined();
    expect(highestImportSeq([ev({ id: "m7e1" }), ev({ id: "3e2" })])).toBe(7);
  });

  it("a directive stamped before prefixed ids counted ignores them (they may predate it)", () => {
    expect(detectSatisfiedCollections(caseWith(MAILBOX), [rule("m2e1", "2026-11-02T08:00:00Z")])).toEqual([]);
  });

  it("a fresh stamp counts prefixed ids; a carried old stamp keeps its scheme", () => {
    const prev = caseWith(undefined);
    prev.forensicTimeline = [rule("m4e1", "2026-11-01T00:00:00Z")];
    const fresh = stampCollectDirectives(
      caseWith({ host: MAILBOX.host, logSource: MAILBOX.logSource }),
      prev,
    );
    expect(fresh.keyQuestions[0].collect).toMatchObject({ issuedAfterImportSeq: 4, seqScheme: "prefixed" });
    const carried = stampCollectDirectives(
      caseWith({ host: MAILBOX.host, logSource: MAILBOX.logSource }),
      caseWith(MAILBOX),
    );
    expect(carried.keyQuestions[0].collect?.seqScheme).toBeUndefined();
    expect(carried.keyQuestions[0].collect?.issuedAfterImportSeq).toBe(1);
  });

  it("an M365 import after the request partly satisfies a windowed mailbox request", () => {
    const got = detectSatisfiedCollections(caseWith({ ...MAILBOX, seqScheme: "prefixed" }), [
      rule("m2e1", "2026-11-02T08:00:00Z"),
      rule("m2e2", "2026-11-02T16:00:00Z"),
    ]);
    expect(got[0]?.missing).toEqual([{ from: "2026-11-02T16:00:00.000Z", to: "2026-11-02T18:00:00.000Z" }]);
  });
});
