import { describe, expect, it } from "vitest";
import { ZodError } from "zod";
import { AiReplyUnreadableError } from "../../../src/analysis/ai/aiReplyUnreadable.js";
import { AiAnswerParseError } from "../../../src/analysis/ai/providerCall.js";
import { WatsonSendCeiling } from "../../../src/analysis/ai/watson/guardedCall.js";
import { mergeOutcome } from "../../../src/analysis/ai/watson/roundOutcome.js";
import { WatsonNoAnswer } from "../../../src/analysis/ai/watson/toolStep.js";
import { emptyWatsonChat } from "../../../src/analysis/ai/watson/types.js";
import { CASE, harness } from "./superPromoteFixtures.js";

// #3875: an automatic reaction (after a star, an import, ...) has no analyst message behind it, so
// its error turn must not ask the analyst to "send your message again".

const NEXT_EVENT = "Watson tries again at the next case event.";
const errorTurn = (error: unknown, reaction?: boolean) => {
  const out = { reply: null, error, shownEvents: [], questions: [] };
  const chat = mergeOutcome(emptyWatsonChat(), out, { usd: 0, tokens: 0 }, 1, undefined, reaction);
  return chat.turns.at(-1)!;
};

const errors: [string, () => Error][] = [
  ["a reply that does not parse", () => new AiAnswerParseError("{", new Error("Unexpected end"))],
  ["an unreadable reply", () => new AiReplyUnreadableError(new ZodError([]))],
  ["no answer after lookups", () => new WatsonNoAnswer(2)],
  ["no answer", () => new WatsonNoAnswer(0)],
  ["the lookup limit", () => new WatsonSendCeiling()],
];

describe("a failed Watson reaction does not ask the analyst to resend (#3875)", () => {
  for (const [name, make] of errors) {
    it(`reaction: ${name} says Watson tries again at the next case event`, () => {
      const turn = errorTurn(make(), true);
      expect(turn).toMatchObject({ role: "system", error: true });
      expect(turn.text).not.toMatch(/send your message/i);
      expect(turn.text.endsWith(NEXT_EVENT)).toBe(true);
    });

    it(`analyst question: ${name} keeps "Send your message again."`, () => {
      expect(errorTurn(make()).text).toMatch(/Send your message again\.$/);
      expect(errorTurn(make(), false).text).toMatch(/Send your message again\.$/);
    });
  }

  it("names the case update in an unreadable reaction reply", () => {
    expect(errorTurn(new AiAnswerParseError("{", new Error("x")), true).text).toBe(
      `The companion cannot read Watson's reply to the case update. ${NEXT_EVENT}`,
    );
  });

  it("an end-to-end reaction round with an unreadable reply saves the reaction wording", async () => {
    const h = await harness(["{}"], { noRawSearch: true });
    const at = new Date().toISOString();
    await h.chatStore.update(CASE, (c) => ({
      ...c,
      pendingCaseEvents: [{ kind: "star", text: "Analyst starred an event", at }],
    }));
    const chat = await h.run("", { reaction: true });
    const last = chat.turns.at(-1)!;
    expect(last).toMatchObject({ role: "system", error: true });
    expect(last.text).not.toMatch(/send your message/i);
    expect(last.text).toContain(NEXT_EVENT);
  });
});
