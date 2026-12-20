import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { WatsonChatStore } from "../../../src/analysis/ai/watson/chatStore.js";
import {
  markLostAnswer,
  WATSON_LOST_TO_RESTART_TEXT,
} from "../../../src/analysis/ai/watson/strandedTurns.js";
import type { WatsonTurn } from "../../../src/analysis/ai/watson/types.js";
import { CaseStore } from "../../../src/storage/caseStore.js";

// #3790: an analyst message whose round was killed (kill -9) before Watson answered gets one
// error note at startup, so the chat does not sit idle with a silent question.

const CASE = "c1";

async function setup(turns: WatsonTurn[]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-watson-stranded-")));
  await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  const chatStore = new WatsonChatStore(cases);
  if (turns.length) await chatStore.update(CASE, (c) => ({ ...c, turns }));
  return chatStore;
}

const turn = (role: WatsonTurn["role"], text: string, error?: boolean): WatsonTurn => ({
  id: `wt-${role}-${text.length}`,
  at: "2026-01-01T00:00:00.000Z",
  role,
  text,
  ...(error ? { error } : {}),
});

describe("markLostAnswer (#3790)", () => {
  it("adds one error note after a trailing analyst turn", async () => {
    const chatStore = await setup([turn("analyst", "what ran on host-a?")]);
    expect(await markLostAnswer(chatStore, CASE)).toBe(1);
    const { turns } = await chatStore.load(CASE);
    expect(turns).toHaveLength(2);
    expect(turns[1]).toMatchObject({ role: "system", text: WATSON_LOST_TO_RESTART_TEXT, error: true });
  });

  it("a second run adds no second note", async () => {
    const chatStore = await setup([turn("analyst", "what ran on host-a?")]);
    await markLostAnswer(chatStore, CASE);
    expect(await markLostAnswer(chatStore, CASE)).toBe(0);
    expect((await chatStore.load(CASE)).turns).toHaveLength(2);
  });

  it("leaves a case alone while a round or admission is live on it", async () => {
    const chatStore = await setup([turn("analyst", "what ran on host-a?")]);
    const running = {
      status: () => ({ since: "", kind: "analyst" as const, queued: 0 }),
      admitting: () => 0,
    };
    const admitted = { status: () => null, admitting: () => 1 };
    expect(await markLostAnswer(chatStore, CASE, running)).toBe(0);
    expect(await markLostAnswer(chatStore, CASE, admitted)).toBe(0);
    expect((await chatStore.load(CASE)).turns).toHaveLength(1);
  });

  it.each([
    ["a Watson answer", [turn("analyst", "q"), turn("watson", "answer")]],
    ["an error note", [turn("analyst", "q"), turn("system", "failed", true)]],
    ["no turn at all", []],
  ])("does not rewrite a chat ending in %s", async (_label, turns) => {
    const chatStore = await setup(turns);
    const spy = vi.spyOn(chatStore, "update");
    expect(await markLostAnswer(chatStore, CASE)).toBe(0);
    expect(spy).not.toHaveBeenCalled();
    expect((await chatStore.load(CASE)).turns).toHaveLength(turns.length);
  });
});

// #3938: every unanswered analyst message is marked, not only the last turn, and questions the
// Telegram mirror accepted but no round ever started are written into the chat with their note.
describe("markLostAnswer marks every lost answer (#3938)", () => {
  const t = (
    id: string,
    role: WatsonTurn["role"],
    text: string,
    extra: Partial<WatsonTurn> = {},
  ): WatsonTurn => ({
    id,
    at: "2026-01-01T00:00:00.000Z",
    role,
    text,
    ...extra,
  });
  const shape = (turns: WatsonTurn[]) =>
    turns.map((x) => (x.text === WATSON_LOST_TO_RESTART_TEXT ? "LOST" : x.id));

  it("marks the question that was running when a later note follows it, at the end of the chat", async () => {
    const chatStore = await setup([
      t("q1", "analyst", "first?"),
      t("a1", "watson", "answer 1"),
      t("q2", "analyst", "killed mid-answer?"),
      t("n1", "system", "a reaction note"),
    ]);
    expect(await markLostAnswer(chatStore, CASE)).toBe(1);
    expect(shape((await chatStore.load(CASE)).turns)).toEqual(["q1", "a1", "q2", "n1", "LOST"]);
    expect(await markLostAnswer(chatStore, CASE)).toBe(0); // idempotent
  });

  it("does not mark a question that was answered or ended in an error", async () => {
    const chatStore = await setup([
      t("q1", "analyst", "a?"),
      t("n1", "system", "note"),
      t("a1", "watson", "answer"),
      t("q2", "analyst", "b?"),
      t("e2", "system", "Watson could not answer", { error: true }),
    ]);
    const spy = vi.spyOn(chatStore, "update");
    expect(await markLostAnswer(chatStore, CASE)).toBe(0);
    expect(spy).not.toHaveBeenCalled();
  });

  it("writes each accepted question that has no turn, each with a lost note, in order", async () => {
    const chatStore = await setup([t("q0", "analyst", "old?"), t("a0", "watson", "old answer")]);
    const accepted = [1, 2, 3].map((n) => ({
      inboundId: `555:${n}`,
      text: `question ${n}?`,
      actor: "555 via telegram",
      at: "2026-01-02T00:00:00.000Z",
    }));
    expect(await markLostAnswer(chatStore, CASE, undefined, accepted)).toBe(3);
    const { turns } = await chatStore.load(CASE);
    expect(turns.slice(2).map((x) => [x.role, x.inboundId ?? null, x.text])).toEqual([
      ["analyst", "555:1", "question 1?"],
      ["system", null, WATSON_LOST_TO_RESTART_TEXT],
      ["analyst", "555:2", "question 2?"],
      ["system", null, WATSON_LOST_TO_RESTART_TEXT],
      ["analyst", "555:3", "question 3?"],
      ["system", null, WATSON_LOST_TO_RESTART_TEXT],
    ]);
    expect(turns[2]).toMatchObject({ actor: "555 via telegram" });
    // A second sweep with the same records writes nothing twice.
    expect(await markLostAnswer(chatStore, CASE, undefined, accepted)).toBe(0);
    expect((await chatStore.load(CASE)).turns).toHaveLength(8);
  });

  it("does not write an accepted question whose round already saved its turn", async () => {
    const chatStore = await setup([
      t("q1", "analyst", "answered?", { inboundId: "555:7" }),
      t("a1", "watson", "yes"),
    ]);
    const accepted = [
      { inboundId: "555:7", text: "answered?", actor: "555 via telegram", at: "2026-01-02T00:00:00.000Z" },
    ];
    expect(await markLostAnswer(chatStore, CASE, undefined, accepted)).toBe(0);
    expect((await chatStore.load(CASE)).turns).toHaveLength(2);
  });
});
