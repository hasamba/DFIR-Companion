import { describe, expect, it } from "vitest";
import { ZodError } from "zod";
import { AiReplyUnreadableError } from "../../../src/analysis/ai/aiReplyUnreadable.js";
import { AiAnswerParseError } from "../../../src/analysis/ai/providerCall.js";
import { WatsonSendCeiling } from "../../../src/analysis/ai/watson/guardedCall.js";
import { PresidioApprovalRequired } from "../../../src/analysis/presidio.js";
import { reactionWillPause } from "../../../src/analysis/ai/watson/reactionState.js";
import { WatsonReactor } from "../../../src/analysis/ai/watson/reactor.js";
import { runWatsonRound } from "../../../src/analysis/ai/watson/round.js";
import {
  WatsonCancelled,
  WatsonCostLimitReached,
  WatsonRoundTimedOut,
} from "../../../src/analysis/ai/watson/roundContext.js";
import { mergeOutcome, type ReactionError } from "../../../src/analysis/ai/watson/roundOutcome.js";
import { WatsonNoAnswer } from "../../../src/analysis/ai/watson/toolStep.js";
import { emptyWatsonChat } from "../../../src/analysis/ai/watson/types.js";
import { CASE, harness } from "./superPromoteFixtures.js";

// #3875: an automatic reaction (after a star, an import, ...) has no analyst message behind it, so
// its error turn must not ask the analyst to "send your message again".

const NEXT_EVENT = "Watson tries again at the next case event.";
const errorTurn = (error: unknown, reaction?: ReactionError) => {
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

// #3889: a reaction error turn names the reaction, never asks for a resend, and never promises a
// retry when the same failure pauses the reactions (the pause turn that follows says what to do).
describe("a Watson reaction error turn agrees with what happens next (#3889)", () => {
  const timedOut = () => new WatsonRoundTimedOut(480_000);
  const costLimit = () => new WatsonCostLimitReached("cost limit ($1.00 of $1.00)");
  const presidio = () => new PresidioApprovalRequired([]);

  it("a timed-out reaction keeps the minutes and the provider hint, with no resend request", () => {
    const text = errorTurn(timedOut(), true).text;
    expect(text).not.toMatch(/send your message/i);
    expect(text).toContain("after 8 minutes");
    expect(text).toContain("Check the provider in Settings.");
    expect(text).toContain("reaction to the case update");
    expect(text.endsWith(NEXT_EVENT)).toBe(true);
  });

  it("a timed-out analyst round keeps its wording", () => {
    expect(errorTurn(timedOut()).text).toBe(timedOut().message);
    expect(errorTurn(timedOut()).text).toMatch(/send your message again\.$/);
  });

  it("a timed-out reaction that pauses the reactions does not say Watson tries again", () => {
    const text = errorTurn(timedOut(), "pause").text;
    expect(text).not.toMatch(/tries again|send your message/i);
    expect(text).toContain("after 8 minutes");
  });

  it("a cost limit or a Presidio hold on a reaction does not say Watson tries again", () => {
    for (const err of [costLimit(), presidio()]) {
      const text = errorTurn(err, "pause").text;
      expect(text).not.toMatch(/tries again/i);
      expect(text).not.toMatch(/This message/);
    }
    expect(errorTurn(presidio(), "pause").text).toMatch(
      /^Watson's reaction to the case update waits for your approval\./,
    );
  });

  it("an analyst round held by Presidio keeps its wording", () => {
    expect(errorTurn(presidio()).text).toMatch(/^This message waits for your approval\./);
  });

  it("reactionWillPause: only a failure that pauses the reactions", () => {
    const chat = emptyWatsonChat();
    const boom = new Error("HTTP 500");
    expect(reactionWillPause(chat, null, boom), "1st failure").toBe(false);
    expect(reactionWillPause({ ...chat, reactionFailures: 1 }, null, boom), "2nd failure").toBe(true);
    expect(reactionWillPause({ ...chat, reactionFailures: 1 }, null, timedOut()), "2nd, timed out").toBe(
      true,
    );
    expect(
      reactionWillPause({ ...chat, reactionFailures: 1, reactionsPaused: "errors" }, null, boom),
      "already paused",
    ).toBe(false);
    expect(reactionWillPause(chat, null, costLimit())).toBe(true);
    expect(reactionWillPause(chat, null, presidio())).toBe(true);
    expect(reactionWillPause({ ...chat, reactionFailures: 1 }, null, new WatsonCancelled()), "a stop").toBe(
      false,
    );
  });

  it("the failure that pauses the reactions does not promise a retry first", async () => {
    const h = await harness(["{}", "{}"], { noRawSearch: true });
    const texts: string[][] = [];
    for (const i of [1, 2]) {
      await h.chatStore.update(CASE, (c) => ({
        ...c,
        pendingCaseEvents: [
          { kind: "star", text: `Analyst starred event ${i}`, at: new Date().toISOString() },
        ],
      }));
      const before = (await h.chatStore.load(CASE)).turns.length;
      texts.push((await h.run("", { reaction: true })).turns.slice(before).map((t) => t.text));
    }
    expect(texts[0].at(-1)!.endsWith(NEXT_EVENT)).toBe(true);
    const second = texts[1];
    expect(second.at(-1)).toMatch(/stopped its automatic reactions because of many errors/);
    expect(second.join(" || ")).not.toMatch(/tries again/i);
  });

  it("a reaction that hits the cost limit pauses with no retry promise (reactor end to end)", async () => {
    const h = await harness(["x"], { noRawSearch: true });
    h.provider.analyze = async () => {
      throw costLimit();
    };
    let fire: (() => void) | undefined;
    const reactor = new WatsonReactor({
      chatStore: h.chatStore,
      runRound: (c, i) => runWatsonRound(h.ctx, c, i),
      isAiEnabled: async () => true,
      isSynthesisBusy: () => false,
      isFrozen: async () => false,
      delayMs: () => 50,
      setTimer: ((fn: () => void) => {
        fire = fn;
        return { unref() {} };
      }) as unknown as typeof setTimeout,
    });
    await h.chatStore.update(CASE, (c) => ({
      ...c,
      analystEngaged: true,
      pendingCaseEvents: [{ kind: "star", text: "Analyst starred e1", at: new Date().toISOString() }],
    }));
    reactor.wake(CASE);
    fire?.();
    await reactor.settled();
    const chat = await h.chatStore.load(CASE);
    expect(chat.reactionsPaused).toBe("limit");
    const [errorTurnText, pauseText] = chat.turns.slice(-2).map((t) => t.text);
    expect(errorTurnText).not.toMatch(/tries again|send your message/i);
    expect(pauseText).toMatch(
      /^Watson stopped its automatic reactions: .*Send a message to start them again\.$/,
    );
  });
});
