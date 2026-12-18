import { describe, expect, it, vi } from "vitest";
import {
  sanitizeWatsonReply,
  watsonModelReplySchema,
  watsonReplySchema,
} from "../../../src/analysis/ai/watson/replySchema.js";
import { WATSON_TURN_TEXT_MAX } from "../../../src/analysis/ai/watson/chatStore.js";
import { getServerLogger } from "../../../src/logging/serverLogger.js";

const parse = (v: unknown) => watsonReplySchema.parse(v);
const qs = new Set(["q1"]);
const ps = new Set(["p1"]);

describe("watsonReplySchema", () => {
  it("parses {} into empty defaults", () => {
    expect(parse({})).toEqual({
      message: "",
      workingOn: "",
      learned: "",
      questionUpdates: [],
      newQuestions: [],
      request: null,
      search: null,
      lookup: null,
      memory: "",
      answer: null,
      writes: { findings: [], nextSteps: [], report: [], stepUpdates: [], findingReviews: [] },
    });
  });
  it("falls back per field on junk", () => {
    const r = parse({ message: 5, questionUpdates: "x", request: 7, search: [] });
    expect(r.message).toBe("");
    expect(r.questionUpdates).toEqual([]);
    expect(r.request).toBeNull();
    expect(r.search).toBeNull();
  });
  it("maps a bad status to unknown", () => {
    const r = parse({ questionUpdates: [{ questionId: "q1", status: "bogus" }] });
    expect(r.questionUpdates[0].status).toBe("unknown");
  });
});

describe("watsonModelReplySchema (#3788)", () => {
  const ok = (v: unknown) => watsonModelReplySchema.safeParse(v).success;
  const step = { priority: "high", action: "pull the Security log", rationale: "", pointer: "" };

  it("rejects a reply with nothing the analyst can see or act on", () => {
    expect(ok({})).toBe(false);
    expect(ok({ findings: [], summary: "x" })).toBe(false);
    expect(ok({ message: "   " })).toBe(false);
    expect(ok({ message: "", memory: "notes only" })).toBe(false);
    expect(ok({ message: "", newQuestions: [], writes: { findings: [] } })).toBe(false);
  });

  it("accepts a reply with any usable content", () => {
    expect(ok({ message: "hi" })).toBe(true);
    expect(ok({ message: "", workingOn: "the logons" })).toBe(true);
    expect(ok({ message: "", learned: "rclone ran" })).toBe(true);
    expect(ok({ message: "", waitingFor: "the analyst" })).toBe(true);
    expect(ok({ message: "", request: { kind: "import", what: "x", why: "y" } })).toBe(true);
    expect(ok({ message: "", search: { pasteId: "p1", terms: ["a"] } })).toBe(true);
    expect(ok({ message: "", lookup: { source: "supertimeline", text: "rclone" } })).toBe(true);
    expect(ok({ message: "", newQuestions: [{ question: "who?", why: "" }] })).toBe(true);
    expect(
      ok({
        message: "",
        questionUpdates: [{ questionId: "q1", status: "answered", answer: "a", pointer: "" }],
      }),
    ).toBe(true);
    expect(ok({ message: "", writes: { nextSteps: [step] } })).toBe(true);
    expect(
      ok({ message: "", answer: { question: "q?", status: "answered", answer: "a", pointer: "" } }),
    ).toBe(true);
  });

  it("leaves the field-lenient schema alone: {} still parses to defaults", () => {
    expect(watsonReplySchema.safeParse({}).success).toBe(true);
  });
});

describe("per-element leniency", () => {
  it("keeps valid elements next to junk", () => {
    const r = parse({
      questionUpdates: ["x", null, 3, { questionId: "q1", status: "answered" }],
      newQuestions: [null, { question: "real?", why: "w" }, "s"],
      search: { pasteId: "p1", terms: ["a", 5, null, "b"] },
    });
    expect(r.questionUpdates.map((u) => u.questionId)).toEqual(["q1"]);
    expect(r.newQuestions.map((q) => q.question)).toEqual(["real?"]);
    expect(r.search?.terms).toEqual(["a", "b"]);
  });
});

describe("sanitizeWatsonReply", () => {
  it("drops blank questions and terms before capping", () => {
    const r = parse({
      newQuestions: [
        { question: "  ", why: "" },
        { question: "", why: "" },
        { question: "a", why: "" },
        { question: "b", why: "" },
        { question: "c", why: "" },
      ],
      search: { pasteId: "p1", terms: ["", "  ", "t"] },
    });
    const out = sanitizeWatsonReply(r, qs, ps, new Set());
    expect(out.newQuestions.map((q) => q.question)).toEqual(["a", "b", "c"]);
    expect(out.search?.terms).toEqual(["t"]);
  });
  it("passes an import request through", () => {
    const r = parse({ request: { kind: "import", what: "event logs", why: "w" } });
    expect(sanitizeWatsonReply(r, qs, ps, new Set()).request).toEqual({
      kind: "import",
      what: "event logs",
      why: "w",
    });
  });
  it("drops updates with unknown questionId", () => {
    const r = parse({
      questionUpdates: [
        { questionId: "q1", status: "answered", answer: "a", pointer: "" },
        { questionId: "zz", status: "answered", answer: "a", pointer: "" },
      ],
    });
    const out = sanitizeWatsonReply(r, qs, ps, new Set());
    expect(out.questionUpdates.map((u) => u.questionId)).toEqual(["q1"]);
  });
  it("drops search with unknown pasteId and caps terms", () => {
    const terms = Array.from({ length: 12 }, () => "x".repeat(300));
    const ok = sanitizeWatsonReply(parse({ search: { pasteId: "p1", terms } }), qs, ps, new Set());
    expect(ok.search?.terms).toHaveLength(8);
    expect(ok.search?.terms[0]).toHaveLength(200);
    expect(
      sanitizeWatsonReply(parse({ search: { pasteId: "nope", terms } }), qs, ps, new Set()).search,
    ).toBeNull();
  });
  it("caps newQuestions, message, memory, query", () => {
    const r = parse({
      message: "m".repeat(WATSON_TURN_TEXT_MAX + 50),
      memory: "m".repeat(5000),
      newQuestions: Array.from({ length: 5 }, (_, i) => ({ question: `q${i}`, why: "w" })),
      request: { kind: "query", language: "vql", query: "q".repeat(20000), why: "w" },
    });
    const out = sanitizeWatsonReply(r, qs, ps, new Set());
    expect(out.message).toHaveLength(WATSON_TURN_TEXT_MAX);
    expect(out.memory).toHaveLength(4000);
    expect(out.newQuestions).toHaveLength(3);
    expect(out.request?.kind === "query" && out.request.query.length).toBe(20000);
  });
  // #3207: a copy-ready query card over the cap is dropped, never cut into a broken query.
  it("drops a copy-ready query card over 20,000 characters instead of cutting it", () => {
    const long = "q".repeat(20001);
    const mk = (request: unknown) => sanitizeWatsonReply(parse({ request }), qs, ps, new Set()).request;
    expect(mk({ kind: "query", language: "kql", query: long, why: "w" })).toBeNull();
    // No Velociraptor on the case: the VQL becomes a card, so the same rule applies.
    expect(mk({ kind: "velociraptor", mode: "hunt", title: "t", vql: long, why: "w" })).toBeNull();
    // No SIEM client: the CQL becomes a card, so the same rule applies.
    expect(mk({ kind: "crowdstrike_search", title: "t", query: long, why: "w" })).toBeNull();
  });
  // #3266: the withheld card is not silent — the reply says so and the server logs it once.
  it("notes a withheld over-length query card in the reply and logs it once", () => {
    const warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => undefined);
    const note = "a query longer than 20,000 characters was withheld — ask for a narrower one";
    const long = "q".repeat(20001);
    const run = (request: unknown, message = "Here is the hunt.") =>
      sanitizeWatsonReply(parse({ message, request }), qs, ps, new Set());
    for (const request of [
      { kind: "query", language: "kql", query: long, why: "w" },
      { kind: "velociraptor", mode: "hunt", title: "t", vql: long, why: "w" },
      { kind: "crowdstrike_search", title: "t", query: long, why: "w" },
    ]) {
      warn.mockClear();
      const out = run(request);
      expect(out.request).toBeNull();
      expect(out.message.startsWith("Here is the hunt.")).toBe(true);
      expect(out.message).toContain(note);
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0][0])).not.toContain("qqqq");
    }
    // A full-length message still fits under the cap with the note at its end.
    const full = run(
      { kind: "query", language: "kql", query: long, why: "w" },
      "m".repeat(WATSON_TURN_TEXT_MAX),
    );
    expect(full.message.length).toBeLessThanOrEqual(WATSON_TURN_TEXT_MAX);
    expect(full.message.endsWith(note)).toBe(true);
    // A card within the cap adds no note and no log line.
    warn.mockClear();
    const ok = run({ kind: "query", language: "kql", query: "q".repeat(20000), why: "w" });
    expect(ok.message).toBe("Here is the hunt.");
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });
  it("normalizes request language", () => {
    const mk = (language: string) =>
      sanitizeWatsonReply(
        parse({ request: { kind: "query", language, query: "q", why: "w" } }),
        qs,
        ps,
        new Set(),
      ).request;
    expect(mk(" KQL ")).toMatchObject({ language: "kql" });
    expect(mk("Esql")).toMatchObject({ language: "esql" });
    expect(mk("powershell")).toMatchObject({ language: "other" });
  });
  it("accepts the five main-source languages of #2667, and still sql and other", () => {
    const mk = (language: string) =>
      sanitizeWatsonReply(
        parse({ request: { kind: "query", language, query: "q", why: "w" } }),
        qs,
        ps,
        new Set(),
      ).request;
    for (const id of ["cbc", "wazuh-dql", "s1-pq", "xql", "aql", "sql", "other"])
      expect(mk(id)).toMatchObject({ language: id });
    expect(mk(" AQL ")).toMatchObject({ language: "aql" });
  });
  it("does not mutate its input", () => {
    const r = parse({ questionUpdates: [{ questionId: "zz" }] });
    sanitizeWatsonReply(r, qs, ps, new Set());
    expect(r.questionUpdates).toHaveLength(1);
  });
});

describe("the answer's link to an existing key question", () => {
  const ans = (matchesQuestionId: unknown) =>
    parse({
      answer: {
        question: "Do we know the initial access?",
        status: "unknown",
        answer: "Not yet.",
        pointer: "",
        relatedEventIds: [],
        matchesQuestionId,
      },
    });
  const sanitized = (matchesQuestionId: unknown) =>
    sanitizeWatsonReply(ans(matchesQuestionId), qs, ps, new Set()).answer;

  it("keeps an id that is on the case's board", () => {
    expect(sanitized("q1")?.matchesQuestionId).toBe("q1");
  });
  it("drops an id that is not on the board, and junk", () => {
    expect(sanitized("q-invented")).not.toHaveProperty("matchesQuestionId");
    expect(sanitized(7)).not.toHaveProperty("matchesQuestionId");
    expect(sanitized("")).not.toHaveProperty("matchesQuestionId");
    expect(sanitized(undefined)).not.toHaveProperty("matchesQuestionId");
  });
});
