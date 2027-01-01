import { writeFile, mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { WATSON_TOO_LARGE_TEXT } from "../../../src/analysis/ai/watson/roundShrink.js";
import type { WatsonRoundContext } from "../../../src/analysis/ai/watson/roundContext.js";
import { WatsonCancelled } from "../../../src/analysis/ai/watson/roundContext.js";
import { ProviderError, type AnalyzeRequest, type AnalyzeResult } from "../../../src/providers/provider.js";
import { Scripted, calls, final, forensic, lastTurn, reply, toolHarness } from "./roundToolsFixtures.js";
import { CASE, ev, lastWatsonTurn } from "./superPromoteFixtures.js";

// #4421: a model refuses Watson's prompt as too long. The round cuts the timeline once and sends
// again; a second refusal says so. Token sizes are estimates, so a real window can be too small.

const EVENTS = 300;
const WORDS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet"];
const word = (n: number): string => `${WORDS[Math.floor(n / 10) % 10]}-${WORDS[n % 10]}`;
const HOST = "ACME-DC01";
const many = () =>
  Array.from({ length: EVENTS }, (_, i) =>
    ev(`e${i}`, {
      timestamp: new Date(Date.UTC(2026, 0, 1, 10, i)).toISOString(),
      description: `process ${word(i)} ${WORDS[Math.floor(i / 100)]} ran from folder ${word(i * 7)} on ${HOST}`,
      asset: HOST,
    }),
  );

const openAiStyle = () => {
  const e = new ProviderError("openai HTTP 400: maximum context length is 128000 tokens", "context");
  e.notAboutTools = true;
  return e;
};
const anthropicStyle = () => new ProviderError("anthropic HTTP 400: prompt is too long", "context");

/** Scripted whose one-step (analyze) calls can be refused too. */
class Refusing extends Scripted {
  constructor(
    steps: ConstructorParameters<typeof Scripted>[0],
    private readonly plain: (Error | string)[] = [],
    private readonly onPlain?: () => void,
  ) {
    super(steps);
  }
  override async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.analyzed.push(req);
    this.onPlain?.();
    const next = this.plain.shift() ?? reply();
    if (next instanceof Error) throw next;
    return { rawText: next, usage: { inputTokens: 10 } };
  }
}

const harnessFor = (p: Scripted, o: Parameters<typeof toolHarness>[1] = {}) =>
  toolHarness(p, { forensic: many(), ...o });

const shownRows = (prompt: string): number => {
  const m = /\(showing (\d+) of (\d+) in-scope events/.exec(prompt);
  return m ? Number(m[1]) : EVENTS;
};

async function storedPaste(ctx: WatsonRoundContext): Promise<void> {
  const paste = {
    id: "p1",
    storedName: "p1.txt",
    filename: "sample.txt",
    bytes: 12,
    lines: 1,
    at: "2026-01-01T00:00:00Z",
  };
  const file = join(ctx.cases.importsDir(CASE), paste.storedName);
  await mkdir(dirname(file), { recursive: true });
  await writeFile(file, "rclone copy\n");
  await ctx.chatStore.update(CASE, (c) => ({ ...c, pastes: [paste], unreadPasteIds: ["p1"] }));
}

describe("tool mode: the first send is refused as too long", () => {
  it.each([
    ["OpenAI-style", openAiStyle],
    ["Anthropic-style", anthropicStyle],
  ])("%s: one smaller resend, no hop, coverage of the accepted prompt", async (_n, refusal) => {
    const p = new Refusing([refusal(), final()]);
    const h = await harnessFor(p);
    const turn = lastWatsonTurn(await h.run());
    expect(p.sent).toHaveLength(2);
    expect(p.analyzed).toHaveLength(0);
    const [a, b] = p.sent;
    expect(b.userPrompt.length).toBeLessThan(a.userPrompt.length);
    expect(b.userPrompt.startsWith(b.cachePrefix!)).toBe(true);
    expect(b.toolChoice).toBe("auto");
    expect(b.idSalt).toBe("t0");
    expect(shownRows(b.userPrompt)).toBeLessThan(shownRows(a.userPrompt));
    expect(turn.coverage?.usedEvents).toBe(shownRows(b.userPrompt));
    expect(turn.coverage?.eventCount).toBe(EVENTS);
  });

  it("the refused call does not use up a lookup", async () => {
    const p = new Refusing([
      openAiStyle(),
      calls(forensic({ text: "alpha" })),
      calls(forensic({ text: "bravo" })),
      final(),
    ]);
    const turn = lastWatsonTurn(await (await harnessFor(p, { maxToolCalls: 2 })).run());
    expect(p.sent).toHaveLength(4);
    expect(turn.lookups).toHaveLength(2);
    expect(p.sent[3].toolChoice).toBe("none");
  });

  it("refused twice: two sends and a clear message", async () => {
    const p = new Refusing([anthropicStyle(), anthropicStyle()]);
    const chat = await (await harnessFor(p)).run();
    expect(p.sent).toHaveLength(2);
    expect(p.analyzed).toHaveLength(0);
    expect(lastTurn(chat)).toMatchObject({ role: "system", error: true });
    expect(lastTurn(chat).text).toContain(WATSON_TOO_LARGE_TEXT);
  });

  it("with retries on, each size is sent once", async () => {
    const p = new Refusing([openAiStyle(), anthropicStyle()]);
    await (await harnessFor(p, { retries: 2 })).run();
    expect(p.sent).toHaveLength(2);
    expect(p.analyzed).toHaveLength(0);
  });

  it("the resend is masked", async () => {
    const p = new Refusing([openAiStyle(), final()]);
    await (await harnessFor(p, { anonymize: true })).run();
    expect(p.sent).toHaveLength(2);
    expect(p.sent[1].userPrompt).not.toContain(HOST);
    expect(p.sent[1].userPrompt.startsWith(p.sent[1].cachePrefix!)).toBe(true);
  });

  it("an unrelated 400 still goes to the one-step lookup with the same prompt", async () => {
    const p = new Refusing([new ProviderError("openai HTTP 400: bad field", "other")]);
    const turn = lastWatsonTurn(await (await harnessFor(p)).run());
    expect(p.sent).toHaveLength(1);
    expect(p.analyzed).toHaveLength(1);
    expect(p.analyzed[0].userPrompt).toBe(p.sent[0].userPrompt);
    expect(shownRows(p.analyzed[0].userPrompt)).toBe(turn.coverage?.usedEvents ?? EVENTS);
  });
});

describe("one-step mode", () => {
  it("one refusal: a smaller resend", async () => {
    const p = new Refusing([], [anthropicStyle()]);
    const turn = lastWatsonTurn(await (await harnessFor(p, { maxToolCalls: 0 })).run());
    expect(p.analyzed).toHaveLength(2);
    expect(shownRows(p.analyzed[1].userPrompt)).toBeLessThan(shownRows(p.analyzed[0].userPrompt));
    expect(turn.coverage?.usedEvents).toBe(shownRows(p.analyzed[1].userPrompt));
  });

  it("two refusals: the message, and no third send", async () => {
    const p = new Refusing([], [anthropicStyle(), anthropicStyle()]);
    const chat = await (await harnessFor(p, { maxToolCalls: 0 })).run();
    expect(p.analyzed).toHaveLength(2);
    expect(lastTurn(chat).text).toContain(WATSON_TOO_LARGE_TEXT);
  });

  it("an unrelated 400 is not resent", async () => {
    const p = new Refusing([], [new ProviderError("openai HTTP 400: bad field", "other")]);
    const chat = await (await harnessFor(p, { maxToolCalls: 0 })).run();
    expect(p.analyzed).toHaveLength(1);
    expect(lastTurn(chat).text).toContain("bad field");
  });

  it("the resend is masked like the first send", async () => {
    const p = new Refusing([], [anthropicStyle()]);
    await (await harnessFor(p, { maxToolCalls: 0, anonymize: true })).run();
    expect(p.analyzed).toHaveLength(2);
    for (const req of p.analyzed) {
      expect(req.userPrompt).not.toContain(HOST);
      expect(req.userPrompt.startsWith(req.cachePrefix!)).toBe(true);
    }
    // Control: without masking, the resent rows do name the host.
    const clear = new Refusing([], [anthropicStyle()]);
    await (await harnessFor(clear, { maxToolCalls: 0 })).run();
    expect(clear.analyzed[1].userPrompt).toContain(HOST);
  });

  it("with retries on, each size is sent once", async () => {
    const p = new Refusing([], [anthropicStyle(), anthropicStyle()]);
    await (await harnessFor(p, { maxToolCalls: 0, retries: 2 })).run();
    expect(p.analyzed).toHaveLength(2);
  });

  it("one refusal with an attached paste: the resend keeps it, and it counts as read", async () => {
    const p = new Refusing([], [anthropicStyle()]);
    const h = await harnessFor(p, { maxToolCalls: 0 });
    await storedPaste(h.ctx);
    const chat = await h.run();
    expect(p.analyzed[1].userPrompt).toContain("rclone copy");
    expect(chat.unreadPasteIds).toEqual([]);
  });

  it("a cancelled round does not resend", async () => {
    const stop = new AbortController();
    const p = new Refusing([], [anthropicStyle()], () => stop.abort(new WatsonCancelled()));
    await (await harnessFor(p, { maxToolCalls: 0, ctx: { signal: stop.signal } })).run();
    expect(p.analyzed).toHaveLength(1);
  });

  it("a double refusal does not say the attached paste could not be read", async () => {
    const p = new Refusing([], [anthropicStyle(), anthropicStyle()]);
    const h = await harnessFor(p, { maxToolCalls: 0 });
    await storedPaste(h.ctx);
    const chat = await h.run();
    expect(chat.unreadPasteIds).toEqual(["p1"]);
    expect(chat.turns.map((t) => t.text).join("\n")).not.toContain("could not read");
  });
});

describe("automatic reaction", () => {
  const pending = async (ctx: WatsonRoundContext) =>
    ctx.chatStore.update(CASE, (c) => ({
      ...c,
      analystEngaged: true,
      pendingCaseEvents: [{ kind: "notebook" as const, text: "notebook edited", at: "2026-01-01T00:00:00Z" }],
    }));

  it("shrinks and answers", async () => {
    const p = new Refusing([], [openAiStyle()]);
    const h = await harnessFor(p);
    await pending(h.ctx);
    const chat = await h.run("", { reaction: true });
    expect(p.analyzed).toHaveLength(2);
    expect(lastTurn(chat).role).toBe("watson");
    expect(chat.reactionFailures ?? 0).toBe(0);
  });

  it("an unrelated 400 is not resent", async () => {
    const p = new Refusing([], [new ProviderError("openai HTTP 400: bad field", "other")]);
    const h = await harnessFor(p);
    await pending(h.ctx);
    await h.run("", { reaction: true });
    expect(p.analyzed).toHaveLength(1);
  });

  it("refused twice: one message", async () => {
    const p = new Refusing([], [openAiStyle(), openAiStyle()]);
    const h = await harnessFor(p);
    await pending(h.ctx);
    const chat = await h.run("", { reaction: true });
    expect(p.analyzed).toHaveLength(2);
    expect(lastTurn(chat).text).toContain(WATSON_TOO_LARGE_TEXT);
  });
});

describe("a later send of the tool loop is refused as too long", () => {
  const lookup = () => calls(forensic({ text: "alpha" }));

  it.each([
    ["OpenAI-style", openAiStyle, 4],
    ["Anthropic-style", anthropicStyle, 4],
    ["at the last allowed send", openAiStyle, 1],
  ])("%s: the one-step lookup runs on a smaller timeline", async (_n, refusal, cap) => {
    const p = new Refusing([lookup(), refusal()]);
    const turn = lastWatsonTurn(await (await harnessFor(p, { maxToolCalls: cap })).run());
    expect(p.sent).toHaveLength(2);
    expect(p.analyzed).toHaveLength(1);
    const prompt = p.analyzed[0].userPrompt;
    expect(shownRows(prompt)).toBeLessThan(shownRows(p.sent[0].userPrompt));
    expect(turn.coverage?.usedEvents).toBe(shownRows(prompt));
    expect(turn.lookups).toHaveLength(1);
  });

  it("the one-step lookup is refused too: the message, and the lookups stay listed", async () => {
    const p = new Refusing([lookup(), openAiStyle()], [openAiStyle()]);
    const chat = await (await harnessFor(p)).run();
    expect(p.analyzed).toHaveLength(1);
    expect(lastTurn(chat).text).toContain(WATSON_TOO_LARGE_TEXT);
    expect(lastTurn(chat).lookups).toHaveLength(1);
  });

  it("the round already shrank: the one-step lookup uses that timeline, no second cut", async () => {
    const p = new Refusing([openAiStyle(), lookup(), openAiStyle()]);
    const turn = lastWatsonTurn(await (await harnessFor(p)).run());
    expect(p.sent).toHaveLength(3);
    expect(p.analyzed).toHaveLength(1);
    expect(shownRows(p.analyzed[0].userPrompt)).toBe(shownRows(p.sent[1].userPrompt));
    expect(turn.coverage?.usedEvents).toBe(shownRows(p.sent[1].userPrompt));
  });
});
