import { describe, it, expect, vi } from "vitest";
import { VertexProvider, vertexChatUrl, vertexModelId } from "../../src/providers/vertex.js";
import { headerRecord, type VertexHeaderSource } from "../../src/providers/vertexAuth.js";
import { ProviderError } from "../../src/providers/provider.js";
import { ThinkingBindingError, type ConverseRequest } from "../../src/providers/toolCalling.js";

// No live Vertex account: every test runs against a mocked chat endpoint and a mocked token source.
const URL_EU =
  "https://europe-west4-aiplatform.googleapis.com/v1/projects/ir-lab-123/locations/europe-west4/endpoints/openapi/chat/completions";

function tokens(...values: string[]): VertexHeaderSource & { calls: number } {
  const src = {
    calls: 0,
    getRequestHeaders: async () => {
      const v = values[Math.min(src.calls, values.length - 1)];
      src.calls++;
      return new Headers({ Authorization: `Bearer ${v}` });
    },
  };
  return src;
}

function reply(message: Record<string, unknown>, finish = "stop") {
  return new Response(
    JSON.stringify({
      choices: [{ message, finish_reason: finish }],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    }),
    {
      status: 200,
      headers: { "content-type": "application/json" },
    },
  );
}

function provider(
  fetchFn: typeof fetch,
  extra: Partial<ConstructorParameters<typeof VertexProvider>[0]> = {},
  src = tokens("tok-1"),
) {
  return new VertexProvider({
    model: "gemini-3.5-flash",
    project: "ir-lab-123",
    region: "europe-west4",
    fetchFn,
    auth: () => src,
    ...extra,
  });
}

const analyzeReq = { systemPrompt: "sys", userPrompt: "user", images: [] };

describe("Vertex endpoint and model", () => {
  it("builds the regional and the global OpenAI-compatible URL", () => {
    expect(vertexChatUrl("ir-lab-123", "europe-west4", "google/gemini-3.5-flash")).toBe(URL_EU);
    expect(vertexChatUrl("ir-lab-123", "global", "google/gemini-3.5-flash")).toBe(
      "https://aiplatform.googleapis.com/v1/projects/ir-lab-123/locations/global/endpoints/openapi/chat/completions",
    );
  });

  it("routes the us and eu multi-regions to Google's fixed hostnames", () => {
    expect(vertexChatUrl("ir-lab-123", "eu", "google/gemini-3.5-flash")).toBe(
      "https://aiplatform.eu.rep.googleapis.com/v1/projects/ir-lab-123/locations/eu/endpoints/openapi/chat/completions",
    );
    expect(vertexChatUrl("ir-lab-123", "us", "google/gemini-3.5-flash")).toMatch(
      /^https:\/\/aiplatform\.us\.rep\.googleapis\.com\/v1\/projects\/ir-lab-123\/locations\/us\//,
    );
  });

  it("adds the google/ prefix to a bare Gemini ID and keeps a prefixed one", () => {
    expect(vertexModelId("gemini-3.5-flash")).toBe("google/gemini-3.5-flash");
    expect(vertexModelId("google/gemini-4-argon")).toBe("google/gemini-4-argon");
  });

  it.each([
    [undefined, "europe-west4", "gemini-3.5-flash", /DFIR_AI_VERTEX_PROJECT/],
    ["ir-lab-123", undefined, "gemini-3.5-flash", /DFIR_AI_VERTEX_REGION/],
    ["ir-lab-123", "bad-host/x", "gemini-3.5-flash", /not a Vertex AI region/],
    ["ir-lab-123", "europe-west4.host#", "gemini-3.5-flash", /not a Vertex AI region/],
    ["Bad/Project", "europe-west4", "gemini-3.5-flash", /not a Google Cloud project ID/],
    ["ir-lab-123", "europe-west4", "claude-sonnet-4-6", /Claude Code provider/],
    ["ir-lab-123", "europe-west4", "meta/llama-4", /Gemini models only/],
    ["ir-lab-123", "europe-west4", "gemma-4-26b-a4b-it-maas", /Gemini models only/],
    ["ir-lab-123", "europe-west4", "google/gemma-4-26b-a4b-it-maas", /Gemini models only/],
  ])("refuses project %s region %s model %s before anything is sent", async (project, region, model, msg) => {
    const fetchFn = vi.fn();
    const src = tokens("tok");
    const p = new VertexProvider({ model, project, region, fetchFn, auth: () => src });
    await expect(p.analyze(analyzeReq)).rejects.toThrow(msg);
    expect(fetchFn).not.toHaveBeenCalled();
    expect(src.calls).toBe(0);
  });

  it("constructs without project, region or credentials (no throw, no I/O)", () => {
    const make = vi.fn();
    const p = new VertexProvider({ model: "gemini-3.5-flash", auth: make });
    expect(p.name).toBe("vertex");
    expect(p.model).toBe("google/gemini-3.5-flash");
    expect(make).not.toHaveBeenCalled();
  });
});

describe("Vertex analyze", () => {
  it("posts JSON mode, the image data URI and the bearer token to the regional endpoint", async () => {
    const fetchFn = vi.fn().mockResolvedValue(reply({ content: '{"ok":true}' }));
    const out = await provider(fetchFn).analyze({
      ...analyzeReq,
      images: [{ mimeType: "image/png", base64: "AAAA" }],
    });
    expect(out.rawText).toBe('{"ok":true}');
    expect(out.usage?.inputTokens).toBe(10);
    const [url, init] = fetchFn.mock.calls[0];
    expect(url).toBe(URL_EU);
    expect(init.headers.authorization).toBe("Bearer tok-1");
    expect(init.redirect).toBe("error");
    const body = JSON.parse(init.body);
    expect(body.model).toBe("google/gemini-3.5-flash");
    expect(body.response_format).toEqual({ type: "json_object" });
    expect(body.messages[1].content[1].image_url.url).toBe("data:image/png;base64,AAAA");
  });

  it("asks the token source on every call, so a refreshed token is used", async () => {
    const fetchFn = vi.fn().mockImplementation(async () => reply({ content: "{}" }));
    const src = tokens("tok-1", "tok-2");
    const p = provider(fetchFn, {}, src);
    await p.analyze(analyzeReq);
    await p.analyze(analyzeReq);
    expect(fetchFn.mock.calls.map((c) => c[1].headers.authorization)).toEqual([
      "Bearer tok-1",
      "Bearer tok-2",
    ]);
  });

  it("reads google-auth-library's Headers object (a spread would lose it)", () => {
    expect(headerRecord(new Headers({ Authorization: "Bearer x", "x-goog-user-project": "p" }))).toEqual({
      authorization: "Bearer x",
      "x-goog-user-project": "p",
    });
  });

  it("a credential failure is an auth error that names neither the key file nor the library text", async () => {
    const fetchFn = vi.fn();
    const src = {
      getRequestHeaders: async () => {
        throw new Error("ENOENT: open '/secret/sa-key.json'");
      },
    };
    const err = await provider(fetchFn, {}, src as unknown as ReturnType<typeof tokens>)
      .analyze(analyzeReq)
      .catch((e) => e);
    expect(err).toBeInstanceOf(ProviderError);
    expect(err.kind).toBe("auth");
    expect(err.message).toMatch(/GOOGLE_APPLICATION_CREDENTIALS/);
    expect(err.message).not.toMatch(/sa-key|secret|ENOENT/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it("a stalled token source times out and never posts", async () => {
    const fetchFn = vi.fn();
    const src = { getRequestHeaders: () => new Promise<Headers>(() => {}) };
    const p = provider(fetchFn, { timeoutMs: 30 }, src as unknown as ReturnType<typeof tokens>);
    const err = await p.analyze(analyzeReq).catch((e) => e);
    expect(err.kind).toBe("transport");
    expect(err.message).toMatch(/credentials/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it.each([
    [
      429,
      { error: { code: 429, status: "RESOURCE_EXHAUSTED", message: "Quota exceeded" } },
      "rate_limit",
      /quota/i,
    ],
    [
      403,
      [{ error: { code: 403, status: "PERMISSION_DENIED", message: "API not enabled" } }],
      "auth",
      /roles\/aiplatform\.user/,
    ],
    [
      404,
      { error: { code: 404, status: "NOT_FOUND", message: "Publisher model not found" } },
      "model",
      /DFIR_AI_VERTEX_REGION/,
    ],
    [401, { error: { code: 401, status: "UNAUTHENTICATED" } }, "auth", /refused the credentials/],
  ])("maps HTTP %s to an analyst-readable %s error", async (status, body, kind, msg) => {
    const fetchFn = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status }));
    const err = await provider(fetchFn)
      .analyze(analyzeReq)
      .catch((e) => e);
    expect(err.kind).toBe(kind);
    expect(err.message).toMatch(/Google Vertex AI/);
    expect(err.message).toMatch(msg);
  });
});

const tool = {
  name: "search",
  description: "search rows",
  parameters: {
    type: "object",
    additionalProperties: false,
    properties: { q: { type: "string" } },
    required: ["q"],
  },
};

function converseReq(transcript: ConverseRequest["transcript"] = []): ConverseRequest {
  return {
    systemPrompt: "sys",
    userPrompt: "q",
    tools: [tool],
    toolChoice: "auto",
    transcript,
  } as unknown as ConverseRequest;
}

describe("Vertex tool turns and thought signatures", () => {
  const signedReply = {
    content: null,
    tool_calls: [
      {
        id: "c1",
        type: "function",
        function: { name: "search", arguments: '{"q":"a"}' },
        extra_content: { google: { thought_signature: "SIG_A" } },
      },
      { id: "c2", type: "function", function: { name: "search", arguments: '{"q":"b"}' } },
    ],
  };

  async function firstTurn() {
    const fetchFn = vi.fn().mockResolvedValueOnce(reply(signedReply, "tool_calls"));
    const p = provider(fetchFn);
    const turn = await p.converse(converseReq());
    return { p, fetchFn, turn };
  }

  function nextBody(fetchFn: ReturnType<typeof vi.fn>) {
    return JSON.parse(fetchFn.mock.calls[1][1].body);
  }

  const results = [
    {
      role: "tool",
      results: [
        { id: "c1", content: "r1" },
        { id: "c2", content: "r2" },
      ],
    },
  ];

  it("sends no JSON mode and Gemini-only tool schemas", async () => {
    const { fetchFn, turn } = await firstTurn();
    const body = JSON.parse(fetchFn.mock.calls[0][1].body);
    expect(body.response_format).toBeUndefined();
    expect(body.tools[0].function.parameters.additionalProperties).toBeUndefined();
    expect(turn.calls.map((c) => c.input)).toEqual([{ q: "a" }, { q: "b" }]);
  });

  it("echoes the signature unchanged on an unchanged turn of two parallel calls", async () => {
    const { p, fetchFn, turn } = await firstTurn();
    fetchFn.mockResolvedValueOnce(reply({ content: '{"answer":"x"}' }));
    const transcript = [
      { role: "assistant", text: turn.text, calls: turn.calls, opaque: turn.opaque },
      ...results,
    ];
    await p.converse({
      ...converseReq(transcript as ConverseRequest["transcript"]),
      toolChoice: "none",
    });
    const assistant = nextBody(fetchFn).messages.find((m: { role: string }) => m.role === "assistant");
    expect(assistant.tool_calls[0].extra_content).toEqual({ google: { thought_signature: "SIG_A" } });
    expect(assistant.tool_calls[1].extra_content).toBeUndefined();
  });

  it.each([
    [
      "a changed call",
      (c: { id: string; name: string; input: Record<string, unknown> }[]) => [
        { ...c[0], input: { q: "MASKED" } },
        c[1],
      ],
    ],
    ["a reordered pair", (c: { id: string; name: string; input: Record<string, unknown> }[]) => [c[1], c[0]]],
    ["a dropped signed call", (c: { id: string; name: string; input: Record<string, unknown> }[]) => [c[1]]],
  ])("puts the documented dummy signature on the first call after %s", async (_name, change) => {
    const { p, fetchFn, turn } = await firstTurn();
    fetchFn.mockResolvedValueOnce(reply({ content: "{}" }));
    const transcript = [
      { role: "assistant", text: "", calls: change(turn.calls), opaque: turn.opaque },
      ...results,
    ];
    await p.converse(converseReq(transcript as ConverseRequest["transcript"]));
    const assistant = nextBody(fetchFn).messages.find((m: { role: string }) => m.role === "assistant");
    expect(assistant.tool_calls[0].extra_content).toEqual({
      google: { thought_signature: "skip_thought_signature_validator" },
    });
    expect(JSON.stringify(assistant)).not.toContain("SIG_A");
  });

  it("gets the token in readyToSend and uses it once, with no second lookup in the send", async () => {
    const fetchFn = vi.fn().mockImplementation(async () => reply({ content: "{}" }));
    const src = tokens("tok-ready", "tok-later");
    const p = provider(fetchFn, {}, src);
    await p.readyToSend();
    expect(src.calls).toBe(1);
    await p.analyze(analyzeReq);
    expect(src.calls).toBe(1);
    expect(fetchFn.mock.calls[0][1].headers.authorization).toBe("Bearer tok-ready");
    await p.analyze(analyzeReq);
    expect(fetchFn.mock.calls[1][1].headers.authorization).toBe("Bearer tok-later");
  });

  it("puts the dummy signature on a signed call the parser had to repair", async () => {
    const repaired = {
      content: null,
      tool_calls: [
        {
          id: "c1",
          type: "function",
          function: { name: "search", arguments: "null" },
          extra_content: { google: { thought_signature: "SIG_A" } },
        },
      ],
    };
    const fetchFn = vi
      .fn()
      .mockResolvedValueOnce(reply(repaired, "tool_calls"))
      .mockResolvedValueOnce(reply({ content: "{}" }));
    const p = provider(fetchFn);
    const turn = await p.converse(converseReq());
    const transcript = [
      { role: "assistant", text: "", calls: turn.calls, opaque: turn.opaque },
      { role: "tool", results: [{ id: "c1", content: "r" }] },
    ];
    await p.converse(converseReq(transcript as ConverseRequest["transcript"]));
    const assistant = JSON.parse(fetchFn.mock.calls[1][1].body).messages.find(
      (m: { role: string }) => m.role === "assistant",
    );
    expect(assistant.tool_calls[0].extra_content).toEqual({
      google: { thought_signature: "skip_thought_signature_validator" },
    });
    expect(JSON.stringify(assistant)).not.toContain("SIG_A");
  });

  it("puts the dummy signature on a tool turn with no stored record", async () => {
    const fetchFn = vi.fn().mockResolvedValue(reply({ content: "{}" }));
    const transcript = [
      { role: "assistant", text: "", calls: [{ id: "c1", name: "search", input: { q: "a" } }] },
      ...results,
    ];
    await provider(fetchFn).converse(converseReq(transcript as ConverseRequest["transcript"]));
    const assistant = JSON.parse(fetchFn.mock.calls[0][1].body).messages.find(
      (m: { role: string }) => m.role === "assistant",
    );
    expect(assistant.tool_calls[0].extra_content).toEqual({
      google: { thought_signature: "skip_thought_signature_validator" },
    });
  });

  it("a signature-validation 400 on a tool turn falls back for this question only", async () => {
    const body = {
      error: {
        code: 400,
        status: "INVALID_ARGUMENT",
        message: "Function call is missing a thought_signature",
      },
    };
    const fetchFn = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status: 400 }));
    const err = await provider(fetchFn)
      .converse(converseReq())
      .catch((e) => e);
    expect(err).toBeInstanceOf(ThinkingBindingError);
  });
});
