// The existing providers pointed at Azure (#3111): the openai provider at an Azure OpenAI v1 endpoint,
// and the anthropic provider at a Claude-on-Foundry endpoint. Checked against Microsoft's and
// Anthropic's documented request shapes with a mocked fetch — no live Azure resource. Resource names
// and keys are synthetic.
import { describe, it, expect } from "vitest";
import { fetchMock, jsonResponse } from "../helpers/fetchMock.js";
import { OpenAIProvider } from "../../src/providers/openai.js";
import { AnthropicProvider } from "../../src/providers/anthropic.js";
import { AzureOpenAIProvider } from "../../src/providers/azure.js";
import { ToolsUnsupportedError } from "../../src/providers/toolCalling.js";
import { req } from "./anthropicToolsHelpers.js";

const V1 = "https://example-res.openai.azure.com/openai/v1";
const FOUNDRY = "https://example-res.services.ai.azure.com/anthropic/v1";

function chatReply(message: Record<string, unknown>, finish_reason = "stop") {
  return { choices: [{ message: { role: "assistant", ...message }, finish_reason }] };
}

describe("openai provider on an Azure OpenAI v1 endpoint (#3111)", () => {
  it("analyze: posts chat completions with the deployment as model, an image, and JSON mode", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(chatReply({ content: '{"summary":"ok"}' })));
    const p = new OpenAIProvider({ apiKey: "azure-test-key", model: "gpt-dep", baseUrl: V1, fetchFn });
    const out = await p.analyze({
      systemPrompt: "s",
      userPrompt: "u",
      images: [{ base64: "AAAA", mimeType: "image/webp" }],
    });
    expect(JSON.parse(out.rawText)).toEqual({ summary: "ok" });
    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe(`${V1}/chat/completions`);
    expect((init?.headers as Record<string, string>).authorization).toBe("Bearer azure-test-key");
    const body = JSON.parse(init?.body as string);
    expect(body.model).toBe("gpt-dep");
    expect(body.response_format).toEqual({ type: "json_object" });
    expect(body.messages[1].content[1].type).toBe("image_url");
  });

  it("accepts the documented trailing-slash base URL without a double slash", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(chatReply({ content: "{}" })));
    const p = new OpenAIProvider({ apiKey: "k", model: "gpt-dep", baseUrl: `${V1}/`, fetchFn });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(fetchFn.mock.calls[0][0]).toBe(`${V1}/chat/completions`);
  });

  it("converse: a Watson tool call round trip", async () => {
    const replies = [
      chatReply(
        {
          content: null,
          tool_calls: [
            { id: "c1", type: "function", function: { name: "forensic_lookup", arguments: '{"q":"h"}' } },
          ],
        },
        "tool_calls",
      ),
      chatReply({ content: "Final answer." }),
    ];
    let i = 0;
    const fetchFn = fetchMock(async () => jsonResponse(replies[i++]));
    const p = new OpenAIProvider({ apiKey: "k", model: "gpt-dep", baseUrl: V1, fetchFn });
    const first = await p.converse(req());
    expect(first.calls[0]?.name).toBe("forensic_lookup");
    const second = await p.converse(
      req({
        transcript: [
          { role: "assistant", text: "", calls: first.calls, opaque: first.opaque },
          { role: "tool", results: [{ id: first.calls[0].id, name: "forensic_lookup", content: "row" }] },
        ],
      }),
    );
    expect(second.text).toBe("Final answer.");
    expect(fetchFn.mock.calls.every(([url]) => url === `${V1}/chat/completions`)).toBe(true);
  });
});

describe("Azure prompt content filter (HTTP 400 code content_filter) (#3111)", () => {
  const filtered = JSON.stringify({
    error: {
      message: "The response was filtered",
      type: null,
      param: "prompt",
      code: "content_filter",
      status: 400,
    },
  });

  it.each([
    ["openai", () => OpenAIProvider],
    ["azure", () => AzureOpenAIProvider],
  ])("%s raises safety_stop so the synthesis fallback runs", async (_n, ctor) => {
    const fetchFn = fetchMock(async () => new Response(filtered, { status: 400 }));
    const Ctor = ctor();
    const p = new Ctor({ apiKey: "k", model: "gpt-dep", baseUrl: V1, fetchFn });
    await expect(p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toMatchObject({
      kind: "safety_stop",
    });
    await expect(p.converse(req())).rejects.toMatchObject({ kind: "safety_stop" });
  });

  it("an unrelated 400 that mentions a filter stays an ordinary error", async () => {
    const body = JSON.stringify({
      error: { code: "invalid_request", message: "content_filter field is invalid" },
    });
    const fetchFn = fetchMock(async () => new Response(body, { status: 400 }));
    const p = new OpenAIProvider({ apiKey: "k", model: "gpt-dep", baseUrl: V1, fetchFn });
    await expect(p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] })).rejects.toMatchObject({
      kind: "other",
    });
  });

  it("a tool-unsupported 400 is still ToolsUnsupportedError", async () => {
    const body = JSON.stringify({ error: { message: "This model does not support tools" } });
    const fetchFn = fetchMock(async () => new Response(body, { status: 400 }));
    const p = new AzureOpenAIProvider({ apiKey: "k", model: "gpt-dep", baseUrl: V1, fetchFn });
    await expect(p.converse(req())).rejects.toBeInstanceOf(ToolsUnsupportedError);
  });
});

describe("anthropic provider on Claude in Microsoft Foundry (#3111)", () => {
  const reply = {
    content: [{ type: "text", text: '{"summary":"ok"}' }],
    stop_reason: "end_turn",
    usage: { input_tokens: 5, output_tokens: 3 },
  };

  it("posts the Messages body to /anthropic/v1/messages with x-api-key", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(reply));
    const p = new AnthropicProvider({
      apiKey: "azure-test-key",
      model: "claude-sonnet-5",
      baseUrl: FOUNDRY,
      fetchFn,
    });
    const out = await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(out.rawText).toBe('{"summary":"ok"}');
    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe(`${FOUNDRY}/messages`);
    const headers = init?.headers as Record<string, string>;
    expect(headers["x-api-key"]).toBe("azure-test-key");
    expect(headers["anthropic-version"]).toBeTruthy();
    const body = JSON.parse(init?.body as string);
    expect(body.model).toBe("claude-sonnet-5");
    expect(body.messages[0].role).toBe("user");
    expect(typeof body.max_tokens).toBe("number");
  });

  it("adds /v1 when the SDK-style Foundry base URL (ending in /anthropic) is pasted", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(reply));
    const p = new AnthropicProvider({
      apiKey: "k",
      model: "claude-sonnet-5",
      baseUrl: "https://example-res.services.ai.azure.com/anthropic/",
      fetchFn,
    });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(fetchFn.mock.calls[0][0]).toBe(`${FOUNDRY}/messages`);
  });

  it("refuses redirects on Foundry for analysis and Watson tool calls, and on other hosts (#3158)", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(reply));
    const p = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-5", baseUrl: FOUNDRY, fetchFn });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    await p.converse(req()).catch(() => undefined);
    expect(fetchFn.mock.calls.map(([, init]) => init?.redirect)).toEqual(["error", "error"]);
    const direct = new AnthropicProvider({ apiKey: "k", model: "claude-sonnet-5", fetchFn });
    await direct.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(fetchFn.mock.calls[2][1]?.redirect).toBe("error");
  });

  it("leaves a non-Azure base URL ending in /anthropic alone", async () => {
    const fetchFn = fetchMock(async () => jsonResponse(reply));
    const p = new AnthropicProvider({
      apiKey: "k",
      model: "claude-sonnet-5",
      baseUrl: "https://gateway.example.test/anthropic",
      fetchFn,
    });
    await p.analyze({ systemPrompt: "s", userPrompt: "u", images: [] });
    expect(fetchFn.mock.calls[0][0]).toBe("https://gateway.example.test/anthropic/messages");
  });
});
