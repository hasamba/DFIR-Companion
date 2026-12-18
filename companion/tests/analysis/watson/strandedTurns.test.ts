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
    expect(await markLostAnswer(chatStore, CASE)).toBe(true);
    const { turns } = await chatStore.load(CASE);
    expect(turns).toHaveLength(2);
    expect(turns[1]).toMatchObject({ role: "system", text: WATSON_LOST_TO_RESTART_TEXT, error: true });
  });

  it("a second run adds no second note", async () => {
    const chatStore = await setup([turn("analyst", "what ran on host-a?")]);
    await markLostAnswer(chatStore, CASE);
    expect(await markLostAnswer(chatStore, CASE)).toBe(false);
    expect((await chatStore.load(CASE)).turns).toHaveLength(2);
  });

  it("leaves a case alone while a round or admission is live on it", async () => {
    const chatStore = await setup([turn("analyst", "what ran on host-a?")]);
    const running = {
      status: () => ({ since: "", kind: "analyst" as const, queued: 0 }),
      admitting: () => 0,
    };
    const admitted = { status: () => null, admitting: () => 1 };
    expect(await markLostAnswer(chatStore, CASE, running)).toBe(false);
    expect(await markLostAnswer(chatStore, CASE, admitted)).toBe(false);
    expect((await chatStore.load(CASE)).turns).toHaveLength(1);
  });

  it.each([
    ["a Watson answer", [turn("analyst", "q"), turn("watson", "answer")]],
    ["an error note", [turn("analyst", "q"), turn("system", "failed", true)]],
    ["no turn at all", []],
  ])("does not rewrite a chat ending in %s", async (_label, turns) => {
    const chatStore = await setup(turns);
    const spy = vi.spyOn(chatStore, "update");
    expect(await markLostAnswer(chatStore, CASE)).toBe(false);
    expect(spy).not.toHaveBeenCalled();
    expect((await chatStore.load(CASE)).turns).toHaveLength(turns.length);
  });
});
