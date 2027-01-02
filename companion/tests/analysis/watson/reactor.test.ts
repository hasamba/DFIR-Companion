import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  WATSON_REACT_REARM_MAX,
  WatsonReactor,
  type WatsonReactorDeps,
} from "../../../src/analysis/ai/watson/reactor.js";
import type { WatsonRoundInput } from "../../../src/analysis/ai/watson/round.js";
import { WatsonCostLimitReached } from "../../../src/analysis/ai/watson/round.js";
import { emptyWatsonChat, type WatsonChat } from "../../../src/analysis/ai/watson/types.js";
import { PresidioApprovalRequired } from "../../../src/analysis/presidio.js";
import type { Tag } from "../../../src/analysis/tags.js";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WATSON_MAX_TURNS, WatsonChatStore } from "../../../src/analysis/ai/watson/chatStore.js";
import type { WatsonReply } from "../../../src/analysis/ai/watson/replySchema.js";
import { mergeOutcome } from "../../../src/analysis/ai/watson/roundOutcome.js";
import type { CaseStore } from "../../../src/storage/caseStore.js";
import { createWatsonCaseEvents } from "../../../src/composition/watsonCaseEvents.js";
import { watsonReactDelayMs } from "../../../src/composition/watsonReactorWiring.js";

// Spec §4.6: Watson reacts by itself to what lands in the case — one round after things go quiet,
// never per file, never chaining rounds, and an import reaction writes nothing to case sections.

const CASE = "c1";
const SEC = 1000;
const DELAY = 60 * SEC;

/** An in-memory chat store with the real one's serialized update(). */
class MemoryChats {
  chat: WatsonChat = emptyWatsonChat();
  private chain: Promise<unknown> = Promise.resolve();
  async load(): Promise<WatsonChat> {
    return this.chat;
  }
  update(_caseId: string, fn: (c: WatsonChat) => WatsonChat | Promise<WatsonChat>): Promise<WatsonChat> {
    const run = this.chain.then(async () => {
      this.chat = await fn(this.chat);
      return this.chat;
    });
    this.chain = run.catch(() => undefined);
    return run;
  }
  async noteIfOpen(caseId: string, fn: (c: WatsonChat) => WatsonChat): Promise<void> {
    await this.update(caseId, fn);
  }
  /** Wait for every queued write. */
  drain(): Promise<WatsonChat> {
    return this.update(CASE, (c) => c);
  }
}

const okReply = {
  message: "Noted.",
  workingOn: "",
  learned: "",
  questionUpdates: [],
  newQuestions: [],
  request: null,
  search: null,
  memory: "",
} as unknown as WatsonReply;

const analystTurn = { id: "wt-1", at: "2026-11-01T00:00:00Z", role: "analyst" as const, text: "hello" };

interface Setup {
  reactor: WatsonReactor;
  chats: MemoryChats;
  rounds: WatsonRoundInput[];
  busy: { value: boolean };
  deps: WatsonReactorDeps;
}

function setup(over: Partial<WatsonReactorDeps> = {}, opts: { analyst?: boolean } = {}): Setup {
  const chats = new MemoryChats();
  if (opts.analyst !== false) chats.chat = { ...chats.chat, turns: [analystTurn], analystEngaged: true };
  const rounds: WatsonRoundInput[] = [];
  const busy = { value: false };
  const deps: WatsonReactorDeps = {
    chatStore: chats,
    // A round consumes the pending events, as runWatsonRound does.
    runRound: async (_caseId, input) => {
      rounds.push(input);
      return chats.update(CASE, (c) => ({ ...c, pendingCaseEvents: [] }));
    },
    isAiEnabled: async () => true,
    isSynthesisBusy: () => busy.value,
    isFrozen: async () => false,
    delayMs: () => DELAY,
    ...over,
  };
  return { reactor: new WatsonReactor(deps), chats, rounds, busy, deps };
}

async function advance(s: Setup, ms: number): Promise<void> {
  await vi.advanceTimersByTimeAsync(ms);
  await s.reactor.settled();
  await s.chats.drain();
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("WatsonReactor", () => {
  it("Watson's own next round is re-checked when the window ends: a Stop chain or Approve drops it", async () => {
    let allowed = true;
    const s = setup({ continueAllowed: async () => allowed });
    s.reactor.note(CASE, { kind: "continue", text: "Watson continues with its next step by itself" });
    allowed = false; // the analyst pressed Stop chain during the wait
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    expect((await s.chats.drain()).pendingCaseEvents).toEqual([]);
  });

  it("a dropped continue still lets a real case event react, and an allowed continue runs", async () => {
    const s = setup({ continueAllowed: async () => false });
    s.reactor.note(CASE, { kind: "continue", text: "Watson continues" });
    s.reactor.note(CASE, { kind: "hunt", text: "A collection finished" });
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(1);
    const ok = setup({ continueAllowed: async () => true });
    ok.reactor.note(CASE, { kind: "continue", text: "Watson continues" });
    await advance(ok, DELAY);
    expect(ok.rounds).toHaveLength(1);
  });

  it("reports a due reaction from the event on, tells the dashboards, and clears it once the round runs", async () => {
    let t = Date.parse("2026-11-16T10:00:00Z");
    const changed: string[] = [];
    const s = setup({ now: () => t, onChanged: (id) => changed.push(id) });
    expect(s.reactor.due(CASE)).toBeNull();
    s.reactor.note(CASE, { kind: "hunt", text: "A collection finished" });
    await s.chats.drain();
    expect(s.reactor.due(CASE)).toEqual({ at: "2026-11-16T10:01:00.000Z", waitingForSynthesis: false });
    expect(changed).toContain(CASE);
    t += DELAY;
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(1);
    expect(s.reactor.due(CASE)).toBeNull();
  });

  it("a due reaction waiting for a synthesis says so", async () => {
    const s = setup();
    s.busy.value = true;
    s.reactor.note(CASE, { kind: "import", text: "An import finished" });
    await s.chats.drain();
    expect(s.reactor.due(CASE)?.waitingForSynthesis).toBe(false);
    await advance(s, DELAY);
    expect(s.reactor.due(CASE)?.waitingForSynthesis).toBe(true);
  });

  it("40 imports one second apart → one round after the quiet window, with no writes", async () => {
    const s = setup();
    for (let i = 0; i < 40; i++) {
      s.reactor.note(CASE, { kind: "import", text: `An import finished (${i})` });
      await advance(s, SEC);
    }
    expect(s.rounds).toHaveLength(0);
    await advance(s, DELAY);
    expect(s.rounds).toEqual([{ text: "", reaction: true, allowWrites: false }]);
    await advance(s, DELAY * 3);
    expect(s.rounds, "a reaction never arms another timer itself").toHaveLength(1);
  });

  it("caps the pending events at 50 through the shared note", async () => {
    const s = setup({ delayMs: () => 0 });
    for (let i = 0; i < 70; i++) s.reactor.note(CASE, { kind: "import", text: `file ${i}` });
    const chat = await s.chats.drain();
    expect(chat.pendingCaseEvents).toHaveLength(50);
    expect(chat.pendingCaseEvents.at(-1)).toMatchObject({ kind: "import", text: "file 69" });
  });

  it("a synthesis busy at fire time → re-armed; the round runs after it ends", async () => {
    const s = setup();
    s.busy.value = true;
    s.reactor.note(CASE, { kind: "import", text: "An import finished" });
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    s.busy.value = false;
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(1);
  });

  it(`re-arms at most ${WATSON_REACT_REARM_MAX} times, then reacts anyway`, async () => {
    const s = setup();
    s.busy.value = true;
    s.reactor.note(CASE, { kind: "notebook", text: "Analyst edited the notebook" });
    for (let i = 0; i < WATSON_REACT_REARM_MAX; i++) await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(1);
  });

  it("a case where Watson was never used → no round, nothing written", async () => {
    const s = setup({}, { analyst: false });
    s.reactor.note(CASE, { kind: "import", text: "An import finished" });
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    expect(s.chats.chat.turns).toHaveLength(0);
  });

  it("a case whose analyst turns rolled off past the turn cap still reacts", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-watson-react-cap-"));
    const real = new WatsonChatStore({
      stateDir: () => root,
      withCaseWrite: <T>(_path: string, fn: () => Promise<T>) => fn(),
    } as unknown as CaseStore);
    await real.update(CASE, (c) => ({ ...c, turns: [analystTurn] }));
    const watsonTurns = Array.from({ length: WATSON_MAX_TURNS + 5 }, (_, i) => ({
      ...analystTurn,
      id: `w${i}`,
      role: "watson" as const,
    }));
    await real.update(CASE, (c) => ({ ...c, turns: [...c.turns, ...watsonTurns] }));
    const stored = await real.load(CASE);
    expect(stored.turns.some((t) => t.role === "analyst")).toBe(false);
    expect(stored.analystEngaged).toBe(true);

    const s = setup({}, { analyst: false });
    s.chats.chat = stored;
    s.reactor.note(CASE, { kind: "notebook", text: "Analyst edited the notebook" });
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(1);
  });

  it("a repeat of the shown event noted mid-round is kept for the next reaction", async () => {
    const s = setup();
    let release: () => void = () => undefined;
    const rounds: WatsonRoundInput[] = [];
    const reactor = new WatsonReactor({
      ...s.deps,
      now: () => Date.now() + rounds.length * 5000,
      // The real merge: remove each shown event once, by value.
      runRound: async (_c, input) => {
        const shown = [...(await s.chats.load()).pendingCaseEvents];
        rounds.push(input);
        if (rounds.length === 1) await new Promise<void>((r) => (release = r));
        return s.chats.update(CASE, (c) =>
          mergeOutcome(c, { reply: okReply, shownEvents: shown, questions: [] }, { usd: 0, tokens: 0 }, 1),
        );
      },
    });
    reactor.note(CASE, { kind: "import", text: "An import finished" });
    await vi.advanceTimersByTimeAsync(DELAY);
    reactor.note(CASE, { kind: "import", text: "An import finished" }); // import B lands mid-round
    await s.chats.drain();
    release();
    await reactor.settled();
    expect((await s.chats.drain()).pendingCaseEvents).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(DELAY);
    await reactor.settled();
    expect(rounds, "Watson reacts to import B too").toHaveLength(2);
  });

  it("AI off, a frozen case, or no pending events → no round", async () => {
    for (const over of [{ isAiEnabled: async () => false }, { isFrozen: async () => true }]) {
      const s = setup(over);
      s.reactor.note(CASE, { kind: "import", text: "An import finished" });
      await advance(s, DELAY);
      expect(s.rounds).toHaveLength(0);
    }
    const s = setup();
    s.reactor.note(CASE, { kind: "import", text: "An import finished" });
    await s.chats.drain();
    s.chats.chat = { ...s.chats.chat, pendingCaseEvents: [] }; // an analyst message read them first
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
  });

  it("DFIR_AI_WATSON_REACT_DELAY_SEC=0 → never arms (the event is still noted)", async () => {
    const s = setup({ delayMs: () => watsonReactDelayMs({ DFIR_AI_WATSON_REACT_DELAY_SEC: "0" }) });
    s.reactor.note(CASE, { kind: "import", text: "An import finished" });
    await advance(s, DELAY * 10);
    expect(s.rounds).toHaveLength(0);
    expect(s.chats.chat.pendingCaseEvents).toHaveLength(1);
  });

  it("reads the delay setting: blank or junk → 60 s, a number → that many seconds", () => {
    expect(watsonReactDelayMs({})).toBe(60_000);
    expect(watsonReactDelayMs({ DFIR_AI_WATSON_REACT_DELAY_SEC: "" })).toBe(60_000);
    expect(watsonReactDelayMs({ DFIR_AI_WATSON_REACT_DELAY_SEC: "soon" })).toBe(60_000);
    expect(watsonReactDelayMs({ DFIR_AI_WATSON_REACT_DELAY_SEC: "-5" })).toBe(60_000);
    expect(watsonReactDelayMs({ DFIR_AI_WATSON_REACT_DELAY_SEC: "30" })).toBe(30_000);
    expect(watsonReactDelayMs({ DFIR_AI_WATSON_REACT_DELAY_SEC: "0" })).toBe(0);
  });

  it("a Presidio hold pauses reactions until an analyst message clears the pause", async () => {
    const held = new PresidioApprovalRequired([]);
    const s = setup({
      runRound: async () => {
        throw held;
      },
    });
    const changed = vi.fn();
    const reactor = new WatsonReactor({ ...s.deps, onChanged: changed });
    reactor.note(CASE, { kind: "notebook", text: "Analyst edited the notebook" });
    await vi.advanceTimersByTimeAsync(DELAY);
    await reactor.settled();
    const chat = await s.chats.drain();
    expect(chat.reactionsPaused).toBe("presidio");
    const turn = chat.turns.at(-1);
    expect(turn?.role).toBe("system");
    expect(turn?.text).toMatch(
      /^Watson stopped its automatic reactions: .+\. Send a message to start them again\.$/,
    );
    expect(changed).toHaveBeenCalledWith(CASE);

    // A later note while paused → no round.
    const runs = vi.fn(s.deps.runRound);
    const paused = new WatsonReactor({ ...s.deps, runRound: runs });
    paused.note(CASE, { kind: "notebook", text: "Analyst edited it again" });
    await vi.advanceTimersByTimeAsync(DELAY);
    await paused.settled();
    expect(runs).not.toHaveBeenCalled();

    // The analyst's next message clears the pause (round.ts); reactions resume.
    s.chats.chat = { ...s.chats.chat, reactionsPaused: undefined };
    const resumed = setup();
    resumed.chats.chat = s.chats.chat;
    resumed.reactor.note(CASE, { kind: "notebook", text: "And once more" });
    await advance(resumed, DELAY);
    expect(resumed.rounds).toHaveLength(1);
  });

  it("a cost or token limit on a reaction pauses with the limit reason", async () => {
    const s = setup({
      runRound: async () => {
        throw new WatsonCostLimitReached("cost limit ($5.00)");
      },
    });
    s.reactor.note(CASE, { kind: "notebook", text: "Analyst edited the notebook" });
    await advance(s, DELAY);
    expect(s.chats.chat.reactionsPaused).toBe("limit");
    expect(s.chats.chat.turns.at(-1)?.text).toContain("cost limit ($5.00)");
  });

  it("events arriving during a reaction arm a new window", async () => {
    let release: () => void = () => undefined;
    const s = setup();
    const rounds: WatsonRoundInput[] = [];
    const reactor = new WatsonReactor({
      ...s.deps,
      runRound: async (_c, input) => {
        rounds.push(input);
        await new Promise<void>((r) => (release = r));
        return s.chats.update(CASE, (c) => ({ ...c, pendingCaseEvents: c.pendingCaseEvents.slice(1) }));
      },
    });
    reactor.note(CASE, { kind: "notebook", text: "first" });
    await vi.advanceTimersByTimeAsync(DELAY);
    reactor.note(CASE, { kind: "star", text: "Analyst starred 1 event: e1" });
    release();
    await reactor.settled();
    await vi.advanceTimersByTimeAsync(DELAY);
    release();
    await reactor.settled();
    expect(rounds).toHaveLength(2);
  });

  it("stop() cancels every armed timer", async () => {
    const s = setup();
    s.reactor.note(CASE, { kind: "import", text: "An import finished" });
    s.reactor.stop();
    await advance(s, DELAY * 2);
    expect(s.rounds).toHaveLength(0);
  });
});

describe("star detection (createWatsonCaseEvents)", () => {
  const star = (id: string): Tag => ({
    id: `t-${id}`,
    targetType: "event",
    targetId: id,
    label: "starred",
    author: "analyst",
    createdAt: "2026-11-01T00:00:00Z",
  });
  const taggerTag = (id: string): Tag => ({
    id: `t-x-${id}`,
    targetType: "event",
    targetId: id,
    label: "lolbin",
    author: "tagger:rule",
    createdAt: "2026-11-01T00:00:00Z",
  });

  it("a tagger tag write → no round; a new star → one round with writes allowed", async () => {
    const s = setup();
    let tags: Tag[] = [star("e1")];
    const events = createWatsonCaseEvents(s.chats, { load: async () => tags });
    events.attach(s.reactor);

    events.tagsChanged(CASE); // first sight: recorded, no wake
    await advance(s, DELAY);
    tags = [...tags, taggerTag("e2"), taggerTag("e3")];
    events.tagsChanged(CASE); // the tagger: no new star
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);

    tags = [...tags, star("e4")];
    events.tagsChanged(CASE);
    await advance(s, DELAY);
    expect(s.rounds).toEqual([{ text: "", reaction: true, allowWrites: true }]);
  });

  describe("the first sight of a case after a server start (#3138)", () => {
    const STARTED = Date.parse("2026-11-10T12:00:00Z");
    const starAt = (id: string, createdAt: string): Tag => ({ ...star(id), createdAt });
    const build = (s: Setup, tags: Tag[]) => {
      const events = createWatsonCaseEvents(s.chats, { load: async () => tags }, undefined, {
        now: () => STARTED,
      });
      events.attach(s.reactor);
      return events;
    };

    it("a star added since the start wakes Watson on the first sight", async () => {
      const s = setup();
      build(s, [starAt("e9", "2026-11-10T12:00:05Z")]).tagsChanged(CASE);
      await advance(s, DELAY);
      expect(s.rounds).toEqual([{ text: "", reaction: true, allowWrites: true }]);
    });

    it("stars that predate the start are recorded silently", async () => {
      const s = setup();
      build(s, [starAt("e1", "2026-11-10T11:59:59Z")]).tagsChanged(CASE);
      await advance(s, DELAY);
      expect(s.rounds).toHaveLength(0);
      expect(s.chats.chat.pendingCaseEvents).toMatchObject([
        { kind: "other", text: "Event tags or stars changed" },
      ]);
    });

    it("a mixed first sight names only the star added since the start", async () => {
      const s = setup();
      const events = build(s, [starAt("e1", "2026-11-01T00:00:00Z"), starAt("e9", "2026-11-10T12:01:00Z")]);
      const noted = vi.spyOn(s.reactor, "note");
      events.tagsChanged(CASE);
      await advance(s, DELAY);
      expect(noted).toHaveBeenCalledWith(CASE, { kind: "star", text: "Analyst starred 1 event: e9" });
      expect(s.rounds).toHaveLength(1);
    });
  });

  it("an import wakes Watson; an import undo or redo is only noted and never wakes it", async () => {
    const s = setup();
    const events = createWatsonCaseEvents(s.chats);
    events.attach(s.reactor);
    events.importChanged(CASE, "undo");
    events.importChanged(CASE, "redo");
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    expect(s.chats.chat.pendingCaseEvents).toMatchObject([
      { kind: "other", text: "An analyst undid an import" },
      { kind: "other", text: "An analyst did an import again after an undo" },
    ]);
    events.importChanged(CASE);
    await advance(s, DELAY);
    expect(s.rounds).toEqual([{ text: "", reaction: true, allowWrites: false }]);
  });

  it("a notebook edit wakes Watson only when the case's AI control includes the notebook", async () => {
    const s = setup();
    let includeNotebook = false;
    const events = createWatsonCaseEvents(s.chats, undefined, { load: async () => ({ includeNotebook }) });
    events.attach(s.reactor);
    events.notebookChanged(CASE);
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    expect(s.chats.chat.pendingCaseEvents).toMatchObject([
      { kind: "other", text: "Analyst edited the notebook" },
    ]);
    includeNotebook = true;
    events.notebookChanged(CASE);
    await advance(s, DELAY);
    expect(s.rounds).toEqual([{ text: "", reaction: true, allowWrites: true }]);
  });

  it("a notebook edit is only noted when the AI control cannot be read", async () => {
    const s = setup();
    const events = createWatsonCaseEvents(s.chats, undefined, {
      load: async () => {
        throw new Error("unreadable");
      },
    });
    events.attach(s.reactor);
    events.notebookChanged(CASE);
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
    expect(s.chats.chat.pendingCaseEvents).toMatchObject([
      { kind: "other", text: "Analyst edited the notebook" },
    ]);
  });

  it("without a reactor, events are only noted (phase 1)", async () => {
    const chats = new MemoryChats();
    const events = createWatsonCaseEvents(chats);
    events.note(CASE, { kind: "import", text: "An import finished" });
    const chat = await chats.drain();
    expect(chat.pendingCaseEvents).toMatchObject([{ kind: "import", text: "An import finished" }]);
  });
});

describe("WatsonReactor.resume (#2774: a reaction pending at a restart)", () => {
  const pending = [{ kind: "hunt" as const, text: "A collection finished", at: "2026-11-16T10:00:00Z" }];
  const withPending = (s: Setup, over: Partial<WatsonChat> = {}) => {
    s.chats.chat = { ...s.chats.chat, pendingCaseEvents: pending, ...over };
  };

  it("re-arms a full quiet window for saved case events, and the reaction runs once it ends", async () => {
    const changed: string[] = [];
    const s = setup({ onChanged: (id) => changed.push(id) });
    withPending(s);
    await s.reactor.resume(CASE);
    expect(s.reactor.due(CASE)).not.toBeNull();
    expect(changed).toContain(CASE);
    await advance(s, DELAY - SEC);
    expect(s.rounds).toHaveLength(0);
    await advance(s, SEC);
    expect(s.rounds).toHaveLength(1);
    expect(s.reactor.due(CASE)).toBeNull();
  });

  it("does nothing with no pending events, paused reactions, an unengaged chat, or reactions off", async () => {
    const empty = setup();
    await empty.reactor.resume(CASE);
    const paused = setup();
    withPending(paused, { reactionsPaused: "limit" });
    await paused.reactor.resume(CASE);
    const unused = setup({}, { analyst: false });
    withPending(unused);
    await unused.reactor.resume(CASE);
    const off = setup({ delayMs: () => 0 });
    withPending(off);
    await off.reactor.resume(CASE);
    for (const s of [empty, paused, unused, off]) {
      expect(s.reactor.due(CASE)).toBeNull();
      await advance(s, DELAY * 2);
      expect(s.rounds).toHaveLength(0);
    }
  });

  it("a re-armed reaction still respects AI off when the window ends", async () => {
    const s = setup({ isAiEnabled: async () => false });
    withPending(s);
    await s.reactor.resume(CASE);
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
  });

  it("does not restart a window a new event already armed, and is a no-op once stopped", async () => {
    let t = Date.parse("2026-11-16T10:00:00Z");
    const s = setup({ now: () => t });
    s.reactor.note(CASE, { kind: "hunt", text: "A collection finished" });
    await s.chats.drain();
    const first = s.reactor.due(CASE);
    t += 10 * SEC;
    await s.reactor.resume(CASE);
    expect(s.reactor.due(CASE)).toEqual(first);
    const stopped = setup();
    withPending(stopped);
    stopped.reactor.stop();
    await stopped.reactor.resume(CASE);
    expect(stopped.reactor.due(CASE)).toBeNull();
  });
});

describe("WatsonReactor.dueFor (#3871: no 'working' for a reaction that will be skipped)", () => {
  async function armed(s: Setup): Promise<WatsonChat> {
    s.reactor.note(CASE, { kind: "hunt", text: "A collection finished" });
    return s.chats.drain();
  }

  it("is null when the chat was never engaged, but the window still arms", async () => {
    const s = setup({}, { analyst: false });
    const chat = await armed(s);
    expect(s.reactor.due(CASE)).not.toBeNull();
    expect(await s.reactor.dueFor(CASE, chat)).toBeNull();
  });

  it("is null when reactions are paused", async () => {
    const s = setup();
    await armed(s);
    const chat = await s.chats.update(CASE, (c) => ({ ...c, reactionsPaused: "limit" }));
    expect(s.reactor.due(CASE)).not.toBeNull();
    expect(await s.reactor.dueFor(CASE, chat)).toBeNull();
  });

  it("is null when AI is off or the case is frozen", async () => {
    const off = setup({ isAiEnabled: async () => false });
    expect(await off.reactor.dueFor(CASE, await armed(off))).toBeNull();
    expect(off.reactor.due(CASE)).not.toBeNull();
    const frozen = setup({ isFrozen: async () => true });
    expect(await frozen.reactor.dueFor(CASE, await armed(frozen))).toBeNull();
    expect(frozen.reactor.due(CASE)).not.toBeNull();
  });

  it("equals due() for an engaged chat with AI on, and is null with no window", async () => {
    const s = setup();
    expect(await s.reactor.dueFor(CASE, await s.chats.drain())).toBeNull();
    const chat = await armed(s);
    expect(await s.reactor.dueFor(CASE, chat)).toEqual(s.reactor.due(CASE));
    expect(s.reactor.due(CASE)).not.toBeNull();
  });

  it("is null once an analyst round consumed every pending event, and the window still skips", async () => {
    const s = setup();
    await armed(s);
    const chat = await s.chats.update(CASE, (c) => ({ ...c, pendingCaseEvents: [] }));
    expect(s.reactor.due(CASE)).not.toBeNull();
    expect(await s.reactor.dueFor(CASE, chat)).toBeNull();
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(0);
  });

  it("AI turned on during the window still runs the round when it ends", async () => {
    let ai = false;
    const s = setup({ isAiEnabled: async () => ai });
    const chat = await armed(s);
    expect(await s.reactor.dueFor(CASE, chat)).toBeNull();
    ai = true;
    await advance(s, DELAY);
    expect(s.rounds).toHaveLength(1);
  });
});
