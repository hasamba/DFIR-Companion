import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { awsError, bedrockWith, converse } from "./bedrockHelpers.js";
import { ProviderError } from "../../src/providers/provider.js";
import { BedrockProvider } from "../../src/providers/bedrock.js";

// #3112: verified against the AWS Converse docs and the real SDK client with a recording handler —
// not against a live Bedrock account.

const base = { systemPrompt: "SYS", userPrompt: "USER", images: [] };
const PNG_1PX =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

describe("Bedrock analyze", () => {
  it("sends system, user text and maxTokens to /model/<id>/converse, SigV4-signed", async () => {
    const env = bedrockWith([converse([{ text: '{"ok":true}' }], "end_turn", { cacheReadInputTokens: 3 })]);
    const out = await env.provider.analyze(base);
    expect(out.rawText).toBe('{"ok":true}');
    expect(out.usage).toEqual({ inputTokens: 10, outputTokens: 5, cacheReadTokens: 3 });
    const { request, body } = env.requests[0];
    expect(request.method).toBe("POST");
    expect(request.hostname).toBe("bedrock-runtime.us-east-1.amazonaws.com");
    expect(decodeURIComponent(request.path)).toBe(
      "/model/us.anthropic.claude-sonnet-4-5-20250929-v1:0/converse",
    );
    expect(request.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\//);
    expect(body.system).toEqual([{ text: "SYS" }]);
    expect(body.messages).toEqual([{ role: "user", content: [{ text: "USER" }] }]);
    expect(body.inferenceConfig).toEqual({ maxTokens: 1000 });
    expect(body.additionalModelRequestFields).toBeUndefined();
  });

  it("encodes an inference-profile ARN in the path", async () => {
    const arn = "arn:aws:bedrock:us-east-1:111122223333:application-inference-profile/abc123";
    const env = bedrockWith([converse([{ text: "x" }])], { model: arn });
    await env.provider.analyze(base);
    expect(decodeURIComponent(env.requests[0].request.path)).toBe(`/model/${arn}/converse`);
    expect(env.provider.supportsThinking).toBe(false);
  });

  it("sends images as base64 bytes with their format", async () => {
    const env = bedrockWith([converse([{ text: "x" }])]);
    await env.provider.analyze({ ...base, images: [{ base64: PNG_1PX, mimeType: "image/png" }] });
    expect(env.requests[0].body.messages[0].content[1]).toEqual({
      image: { format: "png", source: { bytes: PNG_1PX } },
    });
  });

  it("refuses an unsupported image type and too many images before sending", async () => {
    const env = bedrockWith([converse([{ text: "x" }])]);
    await expect(
      env.provider.analyze({ ...base, images: [{ base64: "AA==", mimeType: "image/tiff" }] }),
    ).rejects.toThrow(/PNG, JPEG, GIF or WebP/);
    const many = Array.from({ length: 21 }, () => ({ base64: PNG_1PX, mimeType: "image/png" }));
    await expect(env.provider.analyze({ ...base, images: many })).rejects.toMatchObject({ kind: "context" });
    expect(env.requests).toHaveLength(0);
  });

  it("uses a Bedrock API key as a bearer token instead of SigV4", async () => {
    const env = bedrockWith([converse([{ text: "x" }])], {
      apiKey: "dummy-bedrock-key",
      credentials: undefined,
    });
    await env.provider.analyze(base);
    expect(env.requests[0].request.headers.authorization).toBe("Bearer dummy-bedrock-key");
  });

  it("sends to an endpoint override", async () => {
    const env = bedrockWith([converse([{ text: "x" }])], {
      baseUrl: "https://vpce-1.bedrock-runtime.us-east-1.vpce.amazonaws.com",
    });
    await env.provider.analyze(base);
    expect(env.requests[0].request.hostname).toBe("vpce-1.bedrock-runtime.us-east-1.vpce.amazonaws.com");
    expect(env.provider.endpoint).toContain("vpce-1");
  });

  it("refuses a cleartext endpoint off the operator network, and a malformed region", async () => {
    const http = bedrockWith([converse([{ text: "x" }])], { baseUrl: "http://bedrock.example.com" });
    await expect(http.provider.analyze(base)).rejects.toMatchObject({ kind: "transport" });
    const bad = bedrockWith([converse([{ text: "x" }])], { region: "Virginia" });
    await expect(bad.provider.analyze(base)).rejects.toThrow(/not an AWS region name/);
  });

  it("returns a cut-off answer unless the caller rejects truncation", async () => {
    const env = bedrockWith([converse([{ text: "partial" }], "max_tokens")]);
    expect((await env.provider.analyze(base)).rawText).toBe("partial");
    await expect(env.provider.analyze({ ...base, rejectTruncated: true })).rejects.toMatchObject({
      kind: "output_limit",
    });
  });

  it("maps guardrail and content-filter stops to safety_stop, with the billed usage", async () => {
    for (const stop of ["guardrail_intervened", "content_filtered"]) {
      const env = bedrockWith([converse([{ text: "blocked" }], stop)]);
      const err = (await env.provider.analyze(base).catch((e: unknown) => e)) as ProviderError;
      expect(err.kind).toBe("safety_stop");
      expect(err.usage).toEqual({ inputTokens: 10, outputTokens: 5 });
    }
  });

  it("maps a context-window stop and malformed output", async () => {
    const ctx = bedrockWith([converse([{ text: "x" }], "model_context_window_exceeded")]);
    await expect(ctx.provider.analyze(base)).rejects.toMatchObject({ kind: "context" });
    const bad = bedrockWith([converse([{ text: "x" }], "malformed_model_output")]);
    await expect(bad.provider.analyze(base)).rejects.toMatchObject({ kind: "other" });
  });

  it("ignores reasoning blocks in the answer text", async () => {
    const env = bedrockWith([
      converse([
        { reasoningContent: { reasoningText: { text: "hmm", signature: "S" } } },
        { text: "answer" },
      ]),
    ]);
    expect((await env.provider.analyze(base)).rawText).toBe("answer");
  });
});

describe("Bedrock deep reasoning", () => {
  it("sends a thinking budget to Claude 4.5 and keeps output room above it", async () => {
    const env = bedrockWith([converse([{ text: "x" }])]);
    expect(env.provider.supportsThinking).toBe(true);
    await env.provider.analyze({ ...base, thinkingTokens: 8000 });
    const body = env.requests[0].body;
    expect(body.additionalModelRequestFields).toEqual({ thinking: { type: "enabled", budget_tokens: 8000 } });
    expect(body.inferenceConfig.maxTokens).toBe(12096);
  });

  it("sends adaptive thinking with an effort tier to Claude 4.6+ (no xhigh on 4.6)", async () => {
    const env = bedrockWith([converse([{ text: "x" }])], { model: "us.anthropic.claude-sonnet-4-6" });
    await env.provider.analyze({ ...base, thinkingTokens: 64000 });
    expect(env.requests[0].body.additionalModelRequestFields).toEqual({
      thinking: { type: "adaptive" },
      output_config: { effort: "high" },
    });
    const opus5 = bedrockWith([converse([{ text: "x" }])], { model: "global.anthropic.claude-opus-5" });
    await opus5.provider.analyze({ ...base, thinkingTokens: 64000 });
    expect(opus5.requests[0].body.additionalModelRequestFields.output_config).toEqual({ effort: "xhigh" });
  });

  it("is a no-op on models without known thinking fields (Claude 3.5, Nova)", async () => {
    for (const model of ["anthropic.claude-3-5-sonnet-20240620-v1:0", "us.amazon.nova-pro-v1:0"]) {
      const env = bedrockWith([converse([{ text: "x" }])], { model });
      expect(env.provider.supportsThinking).toBe(false);
      await env.provider.analyze({ ...base, thinkingTokens: 8000 });
      expect(env.requests[0].body.additionalModelRequestFields).toBeUndefined();
    }
  });
});

describe("Bedrock errors through the real SDK", () => {
  it("maps a throttle to rate_limit with an actionable message", async () => {
    const env = bedrockWith([awsError(429, "ThrottlingException", "Too many requests, please wait")]);
    const err = (await env.provider.analyze(base).catch((e: unknown) => e)) as ProviderError;
    expect(err).toBeInstanceOf(ProviderError);
    expect(err.kind).toBe("rate_limit");
    expect(err.message).toMatch(/throttling/i);
  });

  it("maps model-access denial to model and IAM denial to auth", async () => {
    const access = bedrockWith([
      awsError(
        403,
        "AccessDeniedException",
        "You don't have access to the model with the specified model ID.",
      ),
    ]);
    await expect(access.provider.analyze(base)).rejects.toMatchObject({ kind: "model" });
    const iam = bedrockWith([
      awsError(403, "AccessDeniedException", "User is not authorized to perform: bedrock:InvokeModel"),
    ]);
    await expect(iam.provider.analyze(base)).rejects.toMatchObject({ kind: "auth" });
  });

  it("maps validation errors about the model id and the context", async () => {
    const id = bedrockWith([
      awsError(
        400,
        "ValidationException",
        "Invocation of model ID x with on-demand throughput isn't supported.",
      ),
    ]);
    await expect(id.provider.analyze(base)).rejects.toMatchObject({ kind: "model" });
    const ctx = bedrockWith([awsError(400, "ValidationException", "Input is too long for requested model.")]);
    await expect(ctx.provider.analyze(base)).rejects.toMatchObject({ kind: "context" });
  });

  it("maps a too-large output cap to a non-retryable model error that names the setting", async () => {
    const env = bedrockWith([
      awsError(
        400,
        "ValidationException",
        "The maximum tokens you requested exceeds the model limit of 10000.",
      ),
    ]);
    const err = (await env.provider.analyze(base).catch((e: unknown) => e)) as ProviderError;
    expect(err.kind).toBe("model");
    expect(err.message).toMatch(/DFIR_AI_MAX_TOKENS/);
  });

  it("never follows a redirect: a 307 is an error and nothing goes to its target (relates to #3158)", async () => {
    const env = bedrockWith(
      [
        {
          status: 307,
          headers: { location: "https://elsewhere.example.com/model/x/converse" },
          json: { message: "moved" },
        },
      ],
      { apiKey: "dummy-bedrock-key", credentials: undefined },
    );
    await expect(env.provider.analyze(base)).rejects.toBeInstanceOf(ProviderError);
    expect(env.requests).toHaveLength(1);
    expect(env.requests[0].request.hostname).toBe("bedrock-runtime.us-east-1.amazonaws.com");
  });

  it("never puts the API key in an error message", async () => {
    const env = bedrockWith([awsError(403, "AccessDeniedException", "denied")], {
      apiKey: "dummy-bedrock-key",
      credentials: undefined,
    });
    const err = (await env.provider.analyze(base).catch((e: unknown) => e)) as Error;
    expect(err.message).not.toContain("dummy-bedrock-key");
  });

  it("reports an analyst cancel as a cancel, not a provider failure", async () => {
    const env = bedrockWith([converse([{ text: "x" }])]);
    const ctrl = new AbortController();
    ctrl.abort();
    const err = (await env.provider
      .analyze({ ...base, signal: ctrl.signal })
      .catch((e: unknown) => e)) as Error;
    expect(err.name).toBe("AbortError");
  });
});

describe("Bedrock profiles and endpoints", () => {
  const dir = mkdtempSync(join(tmpdir(), "bedrock-profile-"));
  const config = join(dir, "config");
  const creds = join(dir, "credentials");
  writeFileSync(
    config,
    [
      "[default]",
      "region = us-east-1",
      "endpoint_url = https://default-profile-endpoint.example.com",
      "[profile ir]",
      "region = eu-west-1",
      "",
    ].join("\n"),
  );
  writeFileSync(
    creds,
    ["[ir]", "aws_access_key_id = AKIDPROFILE", "aws_secret_access_key = dummy", ""].join("\n"),
  );
  const saved = { ...process.env };
  beforeAll(() => {
    process.env.AWS_CONFIG_FILE = config;
    process.env.AWS_SHARED_CREDENTIALS_FILE = creds;
    delete process.env.AWS_REGION;
    delete process.env.AWS_PROFILE;
    delete process.env.AWS_ENDPOINT_URL;
    delete process.env.AWS_ACCESS_KEY_ID;
    delete process.env.AWS_SECRET_ACCESS_KEY;
  });
  afterAll(() => {
    process.env = saved;
    rmSync(dir, { recursive: true, force: true });
  });

  it("signs with the chosen profile, in its region, and ignores endpoint_url from any profile", async () => {
    const env = bedrockWith([converse([{ text: "x" }])], {
      profile: "ir",
      region: undefined,
      credentials: undefined,
    });
    await env.provider.analyze(base);
    const { request } = env.requests[0];
    expect(request.hostname).toBe("bedrock-runtime.eu-west-1.amazonaws.com");
    expect(request.headers.authorization).toMatch(/Credential=AKIDPROFILE\/\d+\/eu-west-1\//);
  });

  it("keeps the chosen profile's region when a Bedrock API key signs", async () => {
    const env = bedrockWith([converse([{ text: "x" }])], {
      profile: "ir",
      region: undefined,
      credentials: undefined,
      apiKey: "dummy-bedrock-key",
    });
    await env.provider.analyze(base);
    expect(env.requests[0].request.hostname).toBe("bedrock-runtime.eu-west-1.amazonaws.com");
  });

  it("fails with an auth error for a missing profile instead of falling through to another identity", async () => {
    const env = bedrockWith([converse([{ text: "x" }])], { profile: "nope", credentials: undefined });
    await expect(env.provider.analyze(base)).rejects.toMatchObject({ kind: "auth" });
    expect(env.requests).toHaveLength(0);
  });
});

describe("Bedrock construction", () => {
  it("does no I/O and never throws without region or credentials", () => {
    const p = new BedrockProvider({ model: "m" });
    expect(p.name).toBe("bedrock");
    expect(p.endpoint).toContain("bedrock-runtime.");
  });
});
