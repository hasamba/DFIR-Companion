import { describe, it, expect } from "vitest";
import type { InvestigationQuestion } from "../../src/analysis/stateTypes.js";
import { AnalystEditConflict } from "../../src/analysis/analystEdits.js";
import {
  QuestionNotFoundError,
  acceptAiAnswer,
  analystAnswerSignature,
  editAnalystAnswer,
  keepAnalystAnswer,
  protectAnalystQuestion,
} from "../../src/analysis/timeline/analystQuestions.js";
import { keepWatsonAnswers, mergeKeyQuestions } from "../../src/analysis/timeline/watsonQuestions.js";

const AT = "2026-12-01T10:00:00.000Z";

const q = (over: Partial<InvestigationQuestion> = {}): InvestigationQuestion => ({
  id: "q1",
  question: "What was the initial access vector?",
  status: "partial",
  answer: "Phishing, probably",
  pointer: "f1",
  ...over,
});

const edited = (over: Partial<InvestigationQuestion> = {}): InvestigationQuestion => ({
  ...q({ answer: "VPN with stolen credentials", status: "answered" }),
  pinned: true,
  analystEdit: { editedAt: AT, editedBy: "alice" },
  ...over,
});

describe("editAnalystAnswer", () => {
  it("writes the answer and status, pins and marks the question", () => {
    const [out] = editAnalystAnswer(
      [q({ staleReSynth: true, synthesisDisagrees: { status: "unknown", answer: "" } })],
      "q1",
      { answer: "VPN", status: "answered" },
      "alice",
      AT,
    );
    expect(out).toMatchObject({
      answer: "VPN",
      status: "answered",
      pinned: true,
      analystEdit: { editedAt: AT, editedBy: "alice" },
    });
    expect(out.staleReSynth).toBeUndefined();
    expect(out.synthesisDisagrees).toBeUndefined();
  });

  it("keeps the status when none is given and refuses an unknown id", () => {
    expect(editAnalystAnswer([q()], "q1", { answer: "x" }, "a", AT)[0].status).toBe("partial");
    expect(() => editAnalystAnswer([q()], "nope", { answer: "x" }, "a", AT)).toThrow(QuestionNotFoundError);
  });

  it("keeps a waiting AI answer on a new save (#3848)", () => {
    const ai = { status: "answered" as const, answer: "Phishing", pointer: "f2" };
    const start = edited({ analystEdit: { editedAt: AT, editedBy: "alice", aiVersion: ai } });
    const later = "2026-12-01T11:00:00.000Z";
    const [out] = editAnalystAnswer([start], "q1", { answer: "VPN, confirmed" }, "bob", later);
    expect(out.answer).toBe("VPN, confirmed");
    expect(out.analystEdit).toEqual({ editedAt: later, editedBy: "bob", aiVersion: ai });
  });

  it("clears the waiting AI answer when the saved answer and status are that AI answer", () => {
    const ai = { status: "answered" as const, answer: "Phishing", pointer: "f2" };
    const start = edited({ analystEdit: { editedAt: AT, editedBy: "alice", aiVersion: ai } });
    const [same] = editAnalystAnswer([start], "q1", { answer: " Phishing ", status: "answered" }, "bob", AT);
    expect(same.analystEdit).toEqual({ editedAt: AT, editedBy: "bob" });
    const [otherStatus] = editAnalystAnswer(
      [start],
      "q1",
      { answer: "Phishing", status: "partial" },
      "bob",
      AT,
    );
    expect(otherStatus.analystEdit?.aiVersion).toEqual(ai);
  });

  it("refuses a save made from an answer that has since changed", () => {
    expect(() => editAnalystAnswer([q()], "q1", { answer: "x", baseAnswer: "older" }, "a", AT)).toThrow(
      AnalystEditConflict,
    );
  });
});

describe("protectAnalystQuestion", () => {
  it("keeps the analyst answer and stores a different AI answer aside", () => {
    const run = q({
      status: "answered",
      answer: "Phishing email to finance",
      pointer: "f2",
      relatedFindingIds: ["f2"],
    });
    const out = protectAnalystQuestion(edited(), run);
    expect(out.answer).toBe("VPN with stolen credentials");
    expect(out.analystEdit?.aiVersion).toEqual({
      status: "answered",
      answer: "Phishing email to finance",
      pointer: "f2",
      relatedFindingIds: ["f2"],
    });
  });

  it("clears the pending AI answer when the AI now agrees", () => {
    const a = edited({
      analystEdit: {
        editedAt: AT,
        editedBy: "alice",
        aiVersion: { status: "partial", answer: "x", pointer: "" },
      },
    });
    const out = protectAnalystQuestion(a, q({ status: "answered", answer: "VPN with stolen credentials" }));
    expect(out.analystEdit).toEqual({ editedAt: AT, editedBy: "alice" });
  });

  it("is idempotent over a copy it already protected", () => {
    const once = protectAnalystQuestion(edited(), q({ status: "answered", answer: "AI says phishing" }));
    expect(protectAnalystQuestion(edited(), once)).toEqual(once);
  });

  it("returns the analyst question when the run dropped it", () => {
    expect(protectAnalystQuestion(edited(), undefined)).toEqual(edited());
  });
});

describe("accept / keep mine", () => {
  const pending = edited({
    analystEdit: {
      editedAt: AT,
      editedBy: "alice",
      aiVersion: { status: "answered", answer: "Phishing", pointer: "f2", relatedFindingIds: ["f2"] },
    },
  });

  it("accepting puts the AI answer in place and clears the mark", () => {
    const [out] = acceptAiAnswer([pending], "q1", { status: "answered", answer: "Phishing" });
    expect(out).toMatchObject({
      status: "answered",
      answer: "Phishing",
      pointer: "f2",
      relatedFindingIds: ["f2"],
    });
    expect(out.analystEdit).toBeUndefined();
  });

  it("accepting on a Watson question hands it back to synthesis", () => {
    const [out] = acceptAiAnswer([{ ...pending, author: "watson" }], "q1", {
      status: "answered",
      answer: "Phishing",
    });
    expect(out.answeredBy).toBe("synthesis");
  });

  it("refuses a version the analyst was not shown", () => {
    expect(() => acceptAiAnswer([pending], "q1", { status: "answered", answer: "other" })).toThrow(
      AnalystEditConflict,
    );
    expect(() => acceptAiAnswer([edited()], "q1", { status: "answered", answer: "Phishing" })).toThrow(
      AnalystEditConflict,
    );
  });

  it("keep mine drops the AI answer and keeps the mark", () => {
    const [out] = keepAnalystAnswer([pending], "q1", { status: "answered", answer: "Phishing" });
    expect(out.answer).toBe("VPN with stolen credentials");
    expect(out.analystEdit).toEqual({ editedAt: AT, editedBy: "alice" });
  });
});

describe("synthesis keeps analyst answers (mergeKeyQuestions / keepWatsonAnswers)", () => {
  it("a synthesis delta keeps the analyst answer and records the AI one", () => {
    const out = mergeKeyQuestions([edited()], [q({ answer: "Phishing", status: "answered" })], (c) => c);
    expect(out).toHaveLength(1);
    expect(out[0].answer).toBe("VPN with stolen credentials");
    expect(out[0].analystEdit?.aiVersion?.answer).toBe("Phishing");
  });

  it("a delta that drops the question keeps it", () => {
    const out = mergeKeyQuestions([edited()], [q({ id: "q2" })], (c) => c);
    expect(out.map((x) => x.id)).toEqual(["q2", "q1"]);
  });

  it("an edit made while the run worked wins outright", () => {
    const seen = [q()];
    const latest = editAnalystAnswer(seen, "q1", { answer: "mine" }, "a", AT);
    const out = keepWatsonAnswers([q({ answer: "AI v2" })], latest, seen);
    expect(out[0].answer).toBe("mine");
    expect(out[0].analystEdit?.aiVersion).toBeUndefined();
  });

  it("a keep-mine made while the run worked wins outright", () => {
    const seen = [
      edited({
        analystEdit: {
          editedAt: AT,
          editedBy: "a",
          aiVersion: { status: "unknown", answer: "v1", pointer: "" },
        },
      }),
    ];
    const latest = keepAnalystAnswer(seen, "q1", { status: "unknown", answer: "v1" });
    const run = mergeKeyQuestions(seen, [q({ answer: "v1", status: "unknown" })], (c) => c);
    expect(keepWatsonAnswers(run, latest, seen)[0].analystEdit).toEqual({ editedAt: AT, editedBy: "a" });
  });
});

describe("analystAnswerSignature", () => {
  it("is empty without edits and changes with the analyst answer, not with the AI version", () => {
    expect(analystAnswerSignature([q()])).toBe("");
    const a = analystAnswerSignature([edited()]);
    expect(a).not.toBe("");
    expect(analystAnswerSignature([edited({ answer: "other" })])).not.toBe(a);
    const withAi = edited({
      analystEdit: {
        editedAt: AT,
        editedBy: "alice",
        aiVersion: { status: "unknown", answer: "z", pointer: "" },
      },
    });
    expect(analystAnswerSignature([withAi])).toBe(a);
  });
});
