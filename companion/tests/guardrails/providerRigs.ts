// One rig per AI provider class, for providerFamily.test.ts: how to build it on a fake transport and
// how its vendor words each outcome. No network: fetch, the Smithy handler and the CLI runner are fakes.
import type { AIProvider } from "../../src/providers/provider.js";
import { AnthropicProvider } from "../../src/providers/anthropic.js";
import { AzureOpenAIProvider } from "../../src/providers/azure.js";
import { BedrockProvider } from "../../src/providers/bedrock.js";
import { ClaudeCodeProvider } from "../../src/providers/claudeCode.js";
import { CodexProvider } from "../../src/providers/codex.js";
import { GeminiProvider } from "../../src/providers/gemini.js";
import { LiteLlmProvider } from "../../src/providers/litellm.js";
import { OllamaCloudProvider } from "../../src/providers/ollama.js";
import { OpenAIProvider, type OpenAIOptions } from "../../src/providers/openai.js";
import { OpenRouterProvider } from "../../src/providers/openrouter.js";
import { VertexProvider } from "../../src/providers/vertex.js";
import {
  awsError,
  converse,
  DUMMY_CREDS,
  recordingHandler,
  type Canned,
} from "../providers/bedrockHelpers.js";

export type Outcome =
  "ok" | "rate_limit" | "auth" | "network" | "hang" | "refusal" | "truncated" | "empty" | "echoKey";

export const KEY = "fakekey-0123456789-abcdef";
export const REPLY = '{"ok":true}';

export interface Settings {
  maxTokens?: number;
  timeoutMs?: number;
}

export interface Rig {
  /** The provider, and everything it has sent so far as one text. */
  build(outcome: Outcome, settings?: Settings): { provider: AIProvider; sent(): string };
}

/** Never answers; rejects as fetch does once the request's signal aborts. */
function hang(signal: AbortSignal | undefined): Promise<never> {
  return new Promise((_, reject) => {
    const fail = () => reject((signal?.reason as Error | undefined) ?? new Error("aborted"));
    if (signal?.aborted) fail();
    else signal?.addEventListener("abort", fail, { once: true });
  });
}

type Dialect = Record<Exclude<Outcome, "network" | "hang">, { status?: number; body: unknown }>;

const failures = (message: string) => ({
  rate_limit: { status: 429, body: { error: { message: "slow down" } } },
  auth: { status: 401, body: { error: { message: "bad key" } } },
  // A server that quotes the key back in its refusal, as OpenAI-compatible gateways do.
  echoKey: { status: 401, body: { error: { message: `${message} ${KEY}` } } },
});

const chat = (content: string, finish = "stop") => ({
  body: {
    choices: [{ message: { content }, finish_reason: finish }],
    usage: { prompt_tokens: 11, completion_tokens: 7 },
  },
});

const OPENAI: Dialect = {
  ...failures("Incorrect API key provided:"),
  ok: chat(REPLY),
  refusal: chat("", "content_filter"),
  truncated: chat('{"ok":', "length"),
  empty: chat(""),
};

const messages = (text: string, stop = "end_turn") => ({
  body: {
    content: text ? [{ type: "text", text }] : [],
    stop_reason: stop,
    usage: { input_tokens: 11, output_tokens: 7 },
  },
});

const ANTHROPIC: Dialect = {
  ...failures("invalid x-api-key"),
  ok: messages(REPLY),
  refusal: messages("", "refusal"),
  truncated: messages('{"ok":', "max_tokens"),
  empty: messages(""),
};

const candidate = (text: string, finishReason = "STOP") => ({
  body: {
    candidates: [{ content: { parts: text ? [{ text }] : [] }, finishReason }],
    usageMetadata: { promptTokenCount: 11, candidatesTokenCount: 7 },
  },
});

const GEMINI: Dialect = {
  ...failures("API key not valid:"),
  ok: candidate(REPLY),
  refusal: candidate("", "SAFETY"),
  truncated: candidate('{"ok":', "MAX_TOKENS"),
  empty: candidate(""),
};

function httpRig(dialect: Dialect, make: (fetchFn: typeof fetch, settings: Settings) => AIProvider): Rig {
  return {
    build(outcome, settings = {}) {
      const sent: string[] = [];
      const fetchFn = (async (url: string, init: RequestInit) => {
        sent.push(`${url} ${String(init.body)}`);
        if (outcome === "hang") return hang(init.signal ?? undefined);
        if (init.signal?.aborted) return hang(init.signal);
        if (outcome === "network")
          throw new TypeError("fetch failed", { cause: new Error("connect ECONNREFUSED") });
        const reply = dialect[outcome];
        return new Response(JSON.stringify(reply.body), { status: reply.status ?? 200 });
      }) as unknown as typeof fetch;
      return { provider: make(fetchFn, settings), sent: () => sent.join("\n") };
    },
  };
}

const openAi = (Make: new (opts: OpenAIOptions) => OpenAIProvider, over: Partial<OpenAIOptions> = {}) =>
  httpRig(OPENAI, (fetchFn, s) => new Make({ apiKey: KEY, model: "acme-model", fetchFn, ...s, ...over }));

const BEDROCK: Record<Exclude<Outcome, "network" | "hang">, Canned> = {
  ok: converse([{ text: REPLY }], "end_turn", { inputTokens: 11, outputTokens: 7 }),
  rate_limit: awsError(429, "ThrottlingException", "slow down"),
  auth: awsError(403, "AccessDeniedException", "not authorized"),
  echoKey: awsError(403, "AccessDeniedException", `bearer token ${KEY} is not authorized`),
  refusal: converse([], "content_filtered"),
  truncated: converse([{ text: '{"ok":' }], "max_tokens"),
  empty: converse([]),
};

const bedrock: Rig = {
  build(outcome, settings = {}) {
    const { handler, requests } = recordingHandler(
      outcome === "hang" || outcome === "network" ? [] : [BEDROCK[outcome]],
    );
    const requestHandler =
      outcome === "hang"
        ? { ...handler, handle: (_r: unknown, o?: { abortSignal?: AbortSignal }) => hang(o?.abortSignal) }
        : outcome === "network"
          ? {
              ...handler,
              handle: () =>
                Promise.reject(Object.assign(new Error("connect ECONNREFUSED"), { name: "NetworkingError" })),
            }
          : handler;
    const provider = new BedrockProvider({
      model: "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
      region: "us-east-1",
      requestHandler,
      credentials: DUMMY_CREDS,
      apiKey: KEY,
      ...settings,
    });
    return {
      provider,
      // The SDK keeps the model id in the path and the images as base64 in the body.
      sent: () => requests.map((r) => `${r.request.path} ${JSON.stringify(r.body)}`).join("\n"),
    };
  },
};

type Run = { code: number | null; stdout: string; stderr: string; timedOut?: boolean };
type Runner = (o: { args: string[]; stdin: string; signal?: AbortSignal }) => Promise<Run>;

function cliRig(
  stdout: Record<"ok" | "rate_limit" | "auth" | "refusal" | "empty" | "echoKey", string>,
  make: (runner: Runner, settings: Settings) => AIProvider,
): Rig {
  return {
    build(outcome, settings = {}) {
      const sent: string[] = [];
      const runner = async (o: { args: string[]; stdin: string; signal?: AbortSignal }): Promise<Run> => {
        sent.push(`${o.args.join(" ")} ${o.stdin}`);
        // The real runner kills the child on the deadline or the signal and reports timedOut.
        if (outcome === "hang" && o.signal) await hang(o.signal).catch(() => {});
        if (outcome === "hang" || o.signal?.aborted)
          return { code: null, stdout: "", stderr: "", timedOut: true };
        if (outcome === "network") return { code: 1, stdout: "", stderr: "network error: ECONNREFUSED" };
        const text = outcome === "truncated" ? stdout.empty : stdout[outcome];
        return { code: outcome === "ok" || outcome === "empty" ? 0 : 1, stdout: text, stderr: "" };
      };
      return { provider: make(runner, settings), sent: () => sent.join("\n") };
    },
  };
}

const lines = (...events: unknown[]) => events.map((e) => JSON.stringify(e)).join("\n");
const claudeError = (status: number, result: string) =>
  lines({ type: "result", subtype: "error", is_error: true, api_error_status: status, result });

const claudeCode = cliRig(
  {
    ok: lines({
      type: "result",
      subtype: "success",
      result: REPLY,
      usage: { input_tokens: 11, output_tokens: 7 },
    }),
    rate_limit: claudeError(429, "slow down"),
    auth: claudeError(401, "not signed in"),
    echoKey: claudeError(401, "not signed in"),
    refusal: lines({ type: "system", subtype: "informational", content: "safeguards stopped the response" }),
    empty: lines({ type: "result", subtype: "success", result: "" }),
  },
  (runner, s) => new ClaudeCodeProvider({ model: "sonnet", runner, ...s }),
);

const codexError = (message: string) => lines({ type: "error", message });
const codex = cliRig(
  {
    ok: lines(
      { type: "item.completed", item: { type: "agent_message", text: REPLY } },
      { type: "turn.completed", usage: { input_tokens: 11, output_tokens: 7 } },
    ),
    rate_limit: codexError("429 Too Many Requests: rate limit reached"),
    auth: codexError("401 Unauthorized: not logged in"),
    echoKey: codexError("401 Unauthorized"),
    refusal: lines({ type: "item.completed", item: { type: "refusal", refusal: "no" } }),
    empty: "",
  },
  (runner, s) => new CodexProvider({ model: "acme-model", runner, ...s }),
);

/** Keyed by class name; providerFamily.test.ts fails when a provider class has no entry. */
export const RIGS: Record<string, Rig> = {
  OpenAIProvider: openAi(OpenAIProvider),
  OpenRouterProvider: openAi(OpenRouterProvider),
  OllamaCloudProvider: openAi(OllamaCloudProvider),
  LiteLlmProvider: openAi(LiteLlmProvider),
  AzureOpenAIProvider: openAi(AzureOpenAIProvider, { baseUrl: "https://acme.openai.azure.com" }),
  VertexProvider: httpRig(
    OPENAI,
    (fetchFn, s) =>
      new VertexProvider({
        model: "gemini-3.5-flash",
        project: "acme-project",
        region: "us-central1",
        auth: () => ({ getRequestHeaders: async () => ({ authorization: `Bearer ${KEY}` }) }),
        fetchFn,
        ...s,
      }),
  ),
  AnthropicProvider: httpRig(
    ANTHROPIC,
    (fetchFn, s) => new AnthropicProvider({ apiKey: KEY, model: "claude-sonnet-4-5", fetchFn, ...s }),
  ),
  GeminiProvider: httpRig(
    GEMINI,
    (fetchFn, s) => new GeminiProvider({ apiKey: KEY, model: "gemini-1.5-pro", fetchFn, ...s }),
  ),
  BedrockProvider: bedrock,
  ClaudeCodeProvider: claudeCode,
  CodexProvider: codex,
};
