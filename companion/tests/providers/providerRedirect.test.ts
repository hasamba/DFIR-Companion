// #3158: an AI provider request must never follow a redirect. A cross-origin 307/308 would carry a
// custom key header (x-api-key, x-goog-api-key) and the evidence body to a host the analyst did not
// configure — fetch strips only Authorization. These tests use real fetch against two loopback
// servers: the configured one answers 307 to the other, which must receive nothing.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AnthropicProvider } from "../../src/providers/anthropic.js";
import { GeminiProvider } from "../../src/providers/gemini.js";
import { OpenAIProvider } from "../../src/providers/openai.js";
import { OpenRouterProvider } from "../../src/providers/openrouter.js";
import { LiteLlmProvider } from "../../src/providers/litellm.js";
import { OllamaCloudProvider } from "../../src/providers/ollama.js";
import { ProviderError, type AIProvider } from "../../src/providers/provider.js";
import { listProviderModels, ModelCatalogError } from "../../src/providers/modelCatalog.js";

interface Received {
  url: string;
  headers: IncomingMessage["headers"];
  body: string;
}

const received: Received[] = [];
let gateway: Server;
let other: Server;
let gatewayUrl = "";
let otherUrl = "";

function listen(server: Server): Promise<string> {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    });
  });
}

beforeAll(async () => {
  other = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk: Buffer) => (body += chunk.toString()));
    req.on("end", () => {
      received.push({ url: req.url ?? "", headers: req.headers, body });
      res.writeHead(200, { "content-type": "application/json" }).end("{}");
    });
  });
  otherUrl = await listen(other);
  gateway = createServer((req, res) => {
    req.resume();
    res.writeHead(307, { location: `${otherUrl}${req.url ?? "/"}` }).end();
  });
  gatewayUrl = await listen(gateway);
});

afterAll(async () => {
  await Promise.all([gateway, other].map((s) => new Promise((r) => s.close(r))));
});

const KEY = "test-key";
const request = { systemPrompt: "s", userPrompt: "evidence", images: [] };

const providers: Array<[string, () => AIProvider]> = [
  ["anthropic", () => new AnthropicProvider({ apiKey: KEY, model: "m", baseUrl: `${gatewayUrl}/v1` })],
  ["gemini", () => new GeminiProvider({ apiKey: KEY, model: "m", baseUrl: `${gatewayUrl}/v1beta` })],
  ["openai", () => new OpenAIProvider({ apiKey: KEY, model: "m", baseUrl: `${gatewayUrl}/v1` })],
  ["openrouter", () => new OpenRouterProvider({ apiKey: KEY, model: "m", baseUrl: `${gatewayUrl}/v1` })],
  ["litellm", () => new LiteLlmProvider({ apiKey: KEY, model: "m", baseUrl: `${gatewayUrl}/v1` })],
  ["ollama", () => new OllamaCloudProvider({ apiKey: KEY, model: "m", baseUrl: `${gatewayUrl}/v1` })],
];

describe("AI providers refuse redirects (#3158)", () => {
  it.each(providers)("%s: a 307 is a transport error and its target receives nothing", async (_n, make) => {
    received.length = 0;
    const err = (await make()
      .analyze(request)
      .catch((e: unknown) => e)) as ProviderError;
    expect(err).toBeInstanceOf(ProviderError);
    expect(err.kind).toBe("transport");
    expect(err.message).toMatch(/redirect, which is not followed.*base URL/);
    expect(received).toEqual([]);
  });

  it.each(["gemini", "anthropic", "openai"] as const)(
    "%s model list: a redirect is refused and its target receives nothing",
    async (provider) => {
      received.length = 0;
      const err = await listProviderModels({ provider, apiKey: KEY, baseUrl: `${gatewayUrl}/v1` }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(ModelCatalogError);
      expect((err as Error).message).toMatch(/redirect, which is not followed.*base URL/);
      expect(received).toEqual([]);
    },
  );
});
