import { describe, expect, it } from "vitest";
import { runWatsonRound } from "../../../src/analysis/ai/watson/round.js";
import type { WatsonRoundContext } from "../../../src/analysis/ai/watson/roundContext.js";
import { WatsonRunRegistry } from "../../../src/analysis/ai/watson/runRegistry.js";
import { InFlightAiDestinations } from "../../../src/analysis/inFlightAiDestinations.js";
import type { AiRoleDestination } from "../../../src/analysis/localAiProvider.js";
import { ProviderError } from "../../../src/providers/provider.js";
import type { ConverseRequest, ConverseResult } from "../../../src/providers/toolCalling.js";
import { CASE, Scripted, final, lastTurn, toolHarness } from "./roundToolsFixtures.js";
import { harness, type HarnessOpts } from "./superPromoteFixtures.js";

// #3142: a Watson round keeps the provider it was queued with, so it holds that destination for
// Diagnostics from queue time until it ends — answered, failed, stopped or timed out.
const hosted: AiRoleDestination = {
  role: "watson",
  provider: "openai",
  baseUrl: "https://api.example.com/v1",
  model: "test-model",
};

function deferred() {
  let release!: () => void;
  const until = new Promise<void>((r) => (release = r));
  return { until, release };
}

function holder() {
  const held = new InFlightAiDestinations();
  return { held, holdDestination: () => held.hold(hosted) };
}

async function oneStep(replies: string[], o: HarnessOpts, over: Partial<WatsonRoundContext>) {
  const reg = new WatsonRunRegistry();
  const h = await harness(replies, o);
  const ctx: WatsonRoundContext = { ...h.ctx, runs: reg, ...over };
  const run = (text: string) => runWatsonRound(ctx, CASE, { text, source: "dashboard" });
  return { reg, run };
}

describe("a Watson round holds its destination while queued or running (#3142)", () => {
  it("a round queued behind another holds from queue time; both release when they end", async () => {
    const { held, holdDestination } = holder();
    const gate = deferred();
    const started = deferred();
    const h = await oneStep(
      [],
      {
        onCall: async (n) => {
          if (n !== 1) return;
          started.release();
          await gate.until;
        },
      },
      { holdDestination },
    );
    const a = h.run("first question");
    await started.until;
    const b = h.run("second question"); // queued: it has not called the provider yet
    expect(held.list()).toEqual([hosted, hosted]);
    gate.release();
    await Promise.all([a, b]);
    expect(held.list()).toEqual([]);
  });

  it("a stopped queued round releases its hold", async () => {
    const { held, holdDestination } = holder();
    const gate = deferred();
    const started = deferred();
    const h = await oneStep(
      [],
      {
        onCall: async (n) => {
          if (n !== 1) return;
          started.release();
          await gate.until;
        },
      },
      { holdDestination },
    );
    const a = h.run("first question");
    await started.until;
    const b = h.run("second question");
    h.reg.cancel(CASE);
    gate.release();
    await Promise.all([a, b]);
    expect(held.list()).toEqual([]);
  });

  it("an answered round and a failed round both release", async () => {
    const { held, holdDestination } = holder();
    const ok = await toolHarness(new Scripted([final()]), { ctx: { holdDestination } });
    await ok.run();
    expect(held.list()).toEqual([]);
    const bad = await toolHarness(new Scripted([new ProviderError("HTTP 500 boom", "transport")]), {
      ctx: { holdDestination },
    });
    const chat = await bad.run();
    expect(lastTurn(chat).error).toBe(true);
    expect(held.list()).toEqual([]);
  });

  it("a round stopped at its time limit releases", async () => {
    const before = process.env.DFIR_AI_TIMEOUT_MS;
    process.env.DFIR_AI_TIMEOUT_MS = "100"; // limit 200 ms
    try {
      const { held, holdDestination } = holder();
      const abortAware = (req: ConverseRequest): ConverseResult | Error =>
        req.signal?.aborted ? new ProviderError("Scripted transport error: aborted", "transport") : final();
      const hang = () => new Promise<void>((r) => setTimeout(r, 1500));
      const p = new Scripted([abortAware], { onSend: hang });
      const h = await toolHarness(p, { ctx: { runs: new WatsonRunRegistry(), holdDestination } });
      const running = h.run();
      expect(held.list()).toEqual([hosted]);
      await running;
      expect(held.list()).toEqual([]);
    } finally {
      if (before === undefined) delete process.env.DFIR_AI_TIMEOUT_MS;
      else process.env.DFIR_AI_TIMEOUT_MS = before;
    }
  });

  it("a round with no destination to hold runs as before", async () => {
    const ok = await toolHarness(new Scripted([final()]));
    const chat = await ok.run();
    expect(lastTurn(chat).role).toBe("watson");
  });
});
