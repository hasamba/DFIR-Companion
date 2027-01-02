// GUARDRAIL: every AI provider takes the same request and fails the same way.
//
// The providers are read from src/providers (every class that implements AIProvider, and every
// subclass of one). Each is driven on a fake transport through one table of cases: a request option is
// either used or the provider says it cannot, and each vendor failure becomes the shared error kind.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ProviderError, type AIProvider, type AnalyzeRequest } from "../../src/providers/provider.js";
import { KEY, REPLY, RIGS, type Outcome, type Settings } from "./providerRigs.js";

const DIR = join(import.meta.dirname, "..", "..", "src", "providers");
/** Not a model: the canned stand-in of the tests. */
const NOT_A_PROVIDER = new Set(["MockProvider"]);

function providerClasses(): string[] {
  const declared: { name: string; base: string }[] = [];
  for (const file of readdirSync(DIR).filter((f) => f.endsWith(".ts"))) {
    const source = readFileSync(join(DIR, file), "utf8");
    for (const m of source.matchAll(/^export class (\w+) (?:extends|implements) (\w+)/gm))
      declared.push({ name: m[1], base: m[2] });
  }
  const found = new Set(["AIProvider"]);
  for (let size = 0; size !== found.size;) {
    size = found.size;
    for (const c of declared) if (found.has(c.base)) found.add(c.name);
  }
  found.delete("AIProvider");
  return [...found].filter((name) => !NOT_A_PROVIDER.has(name)).sort();
}

/**
 * What a provider does differently from the rest, each with why. Every entry must still hold: a case
 * that starts to behave like its siblings fails until its entry is deleted.
 */
const DIFFERENT: Readonly<Record<string, string>> = {
  "ClaudeCodeProvider max tokens": "the CLI has no output-cap flag, and continues a cut answer itself",
  "CodexProvider max tokens": "the CLI has no output-cap flag",
  "CodexProvider images": "text only: it refuses screenshots in words",
  "ClaudeCodeProvider truncated answer": "the CLI continues a cut answer; there is no stop reason to read",
  "CodexProvider truncated answer": "codex reports no output-limit stop",
  // retry.ts never retries the "timeout" kind, and retries "transport": the two CLIs run once.
  "ClaudeCodeProvider timeout kind": "says timeout, so a hung run is not retried",
  "CodexProvider timeout kind": "says timeout, so a hung run is not retried",
};

const IMAGE = "aW1hZ2Utc2VudGluZWw=";
const request = (over: Partial<AnalyzeRequest> = {}): AnalyzeRequest => ({
  systemPrompt: "SYSTEM-SENTINEL",
  userPrompt: "USER-SENTINEL",
  images: [],
  ...over,
});

interface Run {
  provider: AIProvider;
  sent: string;
  text?: string;
  usage?: { inputTokens?: number; outputTokens?: number };
  error?: Error;
}

async function run(
  name: string,
  outcome: Outcome,
  over: Partial<AnalyzeRequest> = {},
  settings: Settings = {},
): Promise<Run> {
  const { provider, sent } = RIGS[name].build(outcome, settings);
  try {
    const result = await provider.analyze(request(over));
    return { provider, sent: sent(), text: result.rawText, usage: result.usage };
  } catch (error) {
    return { provider, sent: sent(), error: error as Error };
  }
}

const kind = (r: Run) => (r.error instanceof ProviderError ? r.error.kind : (r.error?.name ?? "answered"));

/** Each case answers the word a provider that behaves like its siblings gives, or what it did instead. */
const CASES: Record<string, { want: string; got(name: string): Promise<string> }> = {
  "system and user prompt": {
    want: "sent",
    got: async (n) => {
      const r = await run(n, "ok");
      return r.sent.includes("SYSTEM-SENTINEL") && r.sent.includes("USER-SENTINEL") ? "sent" : "dropped";
    },
  },
  answer: {
    want: `${REPLY} 11/7`,
    got: async (n) => {
      const r = await run(n, "ok");
      return `${r.text ?? r.error?.message} ${r.usage?.inputTokens}/${r.usage?.outputTokens}`;
    },
  },
  images: {
    want: "sent",
    got: async (n) => {
      const r = await run(n, "ok", { images: [{ base64: IMAGE, mimeType: "image/png" }] });
      if (r.error) return "refused";
      return r.sent.includes(IMAGE) ? "sent" : "dropped";
    },
  },
  "max tokens": {
    want: "used",
    got: async (n) => {
      const one = await run(n, "ok", {}, { maxTokens: 23_111 });
      const two = await run(n, "ok", {}, { maxTokens: 34_222 });
      return one.sent === two.sent ? "ignored" : "used";
    },
  },
  "thinking budget": {
    // A provider that cannot think says so (supportsThinking), and the dashboard tells the analyst.
    want: "as it says",
    got: async (n) => {
      const plain = await run(n, "ok");
      const deep = await run(n, "ok", { thinkingTokens: 8_000 });
      const used = plain.sent !== deep.sent;
      return used === (deep.provider.supportsThinking === true) ? "as it says" : `used=${used}`;
    },
  },
  "rate limit": { want: "rate_limit", got: async (n) => kind(await run(n, "rate_limit")) },
  "bad key": { want: "auth", got: async (n) => kind(await run(n, "auth")) },
  "no network": { want: "transport", got: async (n) => kind(await run(n, "network")) },
  "timeout kind": { want: "transport", got: async (n) => kind(await run(n, "hang", {}, { timeoutMs: 20 })) },
  "analyst stop": {
    want: "AbortError",
    got: async (n) => {
      const stop = new AbortController();
      setTimeout(() => stop.abort(), 10);
      const r = await run(n, "hang", { signal: stop.signal }, { timeoutMs: 5_000 });
      return r.error?.name ?? "answered";
    },
  },
  refusal: { want: "safety_stop", got: async (n) => kind(await run(n, "refusal")) },
  "truncated answer": {
    want: "output_limit",
    got: async (n) => kind(await run(n, "truncated", { rejectTruncated: true })),
  },
  "empty answer": { want: "other", got: async (n) => kind(await run(n, "empty")) },
  "key in an error": {
    want: "kept out",
    got: async (n) => {
      const r = await run(n, "echoKey");
      return r.error && !r.error.message.includes(KEY) ? "kept out" : (r.error?.message ?? "answered");
    },
  },
};

describe("AI providers behave alike", () => {
  const providers = providerClasses();

  it("drives every provider class (add a rig in providerRigs.ts for a new one)", () => {
    expect(providers.length).toBeGreaterThan(8);
    expect(providers).toEqual(Object.keys(RIGS).sort());
  });

  it("handles every option and failure as its siblings do, or says why not", async () => {
    const found: Record<string, string> = {};
    for (const name of providers) {
      for (const [label, check] of Object.entries(CASES)) {
        const got = await check.got(name);
        if (got !== check.want) found[`${name} ${label}`] = got;
      }
    }
    if (process.env.DEBUG_PROVIDERS) console.log(JSON.stringify(found, null, 1));
    expect(Object.keys(found).sort()).toEqual(Object.keys(DIFFERENT).sort());
  }, 60_000);
});
