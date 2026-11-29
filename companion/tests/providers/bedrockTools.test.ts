import { describe, expect, it } from "vitest";
import { awsError, bedrockWith, converse, type Body } from "./bedrockHelpers.js";
import { req, TOOL } from "./anthropicToolsHelpers.js";
import { turnOf } from "./toolAdapterHelpers.js";
import {
  ThinkingBindingError,
  ToolsUnsupportedError,
  type ConverseResult,
  type ToolTurn,
} from "../../src/providers/toolCalling.js";
import { ProviderError } from "../../src/providers/provider.js";
import { NO_TOOLS_LINE, acceptsToolStatus } from "../../src/providers/bedrockTools.js";

// #3112: Watson's tool turns on the Converse API, through the real SDK client and a recording handler.

const use = (id: string | undefined, input: Record<string, unknown>) => ({
  toolUse: { ...(id !== undefined ? { toolUseId: id } : {}), name: "forensic_lookup", input },
});
const reasoning = (text: string, signature: string) => ({
  reasoningContent: { reasoningText: { text, signature } },
});
const resultsFor = (r: ConverseResult, isError = false): ToolTurn => ({
  role: "tool",
  results: r.calls.map((c) => ({
    id: c.id,
    name: c.name,
    content: `rows for ${c.id}`,
    ...(isError ? { isError } : {}),
  })),
});
const assistantBlocks = (body: Body, i = 1) => body.messages[i].content;

describe("Bedrock converse request", () => {
  it("declares tools with toolChoice auto and parses a tool call", async () => {
    const env = bedrockWith([converse([use("tooluse_A1", { text: "psexec" })], "tool_use")]);
    const r = await env.provider.converse(req());
    expect(r.calls).toEqual([{ id: "tooluse_A1", name: "forensic_lookup", input: { text: "psexec" } }]);
    expect(r.usage).toEqual({ inputTokens: 10, outputTokens: 5 });
    const body = env.requests[0].body;
    expect(body.toolConfig).toEqual({
      tools: [
        {
          toolSpec: {
            name: TOOL.name,
            description: TOOL.description,
            inputSchema: { json: TOOL.parameters },
          },
        },
      ],
      toolChoice: { auto: {} },
    });
    expect(body.system).toEqual([{ text: "You are Watson." }]);
  });

  it("sends tool results with status on Claude, and without it on other models", async () => {
    const first = converse([use("tooluse_A1", { text: "a" })], "tool_use");
    const claude = bedrockWith([first, converse([{ text: "{}" }])]);
    const r1 = await claude.provider.converse(req());
    await claude.provider.converse(req({ transcript: [turnOf(r1), resultsFor(r1, true)] }));
    expect(claude.requests[1].body.messages[2].content[0]).toEqual({
      toolResult: {
        toolUseId: "tooluse_A1",
        content: [{ text: "Error: rows for tooluse_A1" }],
        status: "error",
      },
    });
    const llama = bedrockWith([first, converse([{ text: "{}" }])], {
      model: "us.meta.llama4-maverick-17b-instruct-v1:0",
    });
    const r2 = await llama.provider.converse(req());
    await llama.provider.converse(req({ transcript: [turnOf(r2), resultsFor(r2)] }));
    expect(llama.requests[1].body.messages[2].content[0].toolResult.status).toBeUndefined();
    expect(acceptsToolStatus("us.amazon.nova-pro-v1:0")).toBe(true);
  });

  it("'none' keeps the tools, adds no toolChoice, and asks for an answer inside the last tool result", async () => {
    const env = bedrockWith([
      converse([use("tooluse_A1", { text: "a" })], "tool_use"),
      converse([{ text: "{}" }]),
    ]);
    const r1 = await env.provider.converse(req());
    await env.provider.converse(req({ transcript: [turnOf(r1), resultsFor(r1)], toolChoice: "none" }));
    const body = env.requests[1].body;
    expect(body.toolConfig.toolChoice).toBeUndefined();
    expect(body.toolConfig.tools).toHaveLength(1);
    const last = body.messages.at(-1).content;
    expect(last).toHaveLength(1);
    expect(last[0].toolResult.content[0].text).toBe(`rows for tooluse_A1\n\n${NO_TOOLS_LINE}`);
    expect(body.system).toEqual([{ text: "You are Watson." }]);
  });

  it("'none' with no tool turns sends no toolConfig and the instruction as text", async () => {
    const env = bedrockWith([converse([{ text: "{}" }])]);
    await env.provider.converse(req({ toolChoice: "none" }));
    expect(env.requests[0].body.toolConfig).toBeUndefined();
    expect(env.requests[0].body.messages[0].content.at(-1)).toEqual({ text: NO_TOOLS_LINE });
  });

  it("sends Nova only the tool-schema root fields it supports, and caps its output at 10K", async () => {
    const tool = { ...TOOL, parameters: { ...TOOL.parameters, additionalProperties: false } };
    const nova = bedrockWith([converse([{ text: "{}" }])], {
      model: "us.amazon.nova-pro-v1:0",
      maxTokens: 16000,
    });
    await nova.provider.converse(req({ tools: [tool] }));
    expect(nova.requests[0].body.toolConfig.tools[0].toolSpec.inputSchema.json).toEqual(TOOL.parameters);
    expect(nova.requests[0].body.inferenceConfig).toEqual({ maxTokens: 10000 });
    const claude = bedrockWith([converse([{ text: "{}" }])], { maxTokens: 16000 });
    await claude.provider.converse(req({ tools: [tool] }));
    expect(claude.requests[0].body.toolConfig.tools[0].toolSpec.inputSchema.json.additionalProperties).toBe(
      false,
    );
    expect(claude.requests[0].body.inferenceConfig).toEqual({ maxTokens: 16000 });
  });

  it("gives a call with a missing or unsafe id a wire-safe synthetic id", async () => {
    const env = bedrockWith([
      converse([use(undefined, { text: "a" }), use("bad id!", { text: "b" })], "tool_use"),
    ]);
    const r = await env.provider.converse(req({ idSalt: "t0" }));
    expect(r.calls.map((c) => c.id)).toEqual(["tooluse_dfir_t0_0", "tooluse_dfir_t0_1"]);
  });
});

describe("Bedrock reasoning echo", () => {
  it("echoes reasoning blocks unchanged and in place on the next send", async () => {
    const env = bedrockWith([
      converse(
        [reasoning("look up psexec", "SIG1"), { text: "Checking." }, use("tooluse_A1", { text: "a" })],
        "tool_use",
      ),
      converse([{ text: "{}" }]),
    ]);
    const r1 = await env.provider.converse(req());
    expect(r1.opaqueText).toEqual(["look up psexec"]);
    const next = req({ transcript: [turnOf(r1), resultsFor(r1)] });
    expect(env.provider.echoedReadableText(next)).toEqual(["look up psexec"]);
    await env.provider.converse(next);
    expect(assistantBlocks(env.requests[1].body)).toEqual([
      reasoning("look up psexec", "SIG1"),
      { text: "Checking." },
      { toolUse: { toolUseId: "tooluse_A1", name: "forensic_lookup", input: { text: "a" } } },
    ]);
  });

  it("echoes empty-text signed reasoning (Claude 5 default display) unchanged", async () => {
    const env = bedrockWith([
      converse([reasoning("", "SIG0"), use("tooluse_A1", { text: "a" })], "tool_use"),
      converse([{ text: "{}" }]),
    ]);
    const r1 = await env.provider.converse(req());
    expect(r1.opaqueText).toBeUndefined();
    await env.provider.converse(req({ transcript: [turnOf(r1), resultsFor(r1)] }));
    expect(assistantBlocks(env.requests[1].body)[0]).toEqual(reasoning("", "SIG0"));
  });

  it("drops a 'none' reply's reasoning on a later send, which no longer carries the no-tools line", async () => {
    const env = bedrockWith([
      converse([use("tooluse_A1", { text: "a" })], "tool_use"),
      converse([reasoning("r", "SIG2"), { text: "partial" }, use("tooluse_B1", { text: "b" })], "tool_use"),
      converse([{ text: "{}" }]),
    ]);
    const r1 = await env.provider.converse(req());
    const t1: ToolTurn[] = [turnOf(r1), resultsFor(r1)];
    const r2 = await env.provider.converse(req({ transcript: t1, toolChoice: "none" }));
    await env.provider.converse(req({ transcript: [...t1, turnOf(r2), resultsFor(r2)], toolChoice: "none" }));
    const blocks = env.requests[2].body.messages[3].content;
    expect(blocks.some((b: Body) => b.reasoningContent)).toBe(false);
  });

  it("round-trips redacted reasoning bytes", async () => {
    const data = Buffer.from("opaque-bytes").toString("base64");
    const env = bedrockWith([
      converse(
        [{ reasoningContent: { redactedContent: data } }, use("tooluse_A1", { text: "a" })],
        "tool_use",
      ),
      converse([{ text: "{}" }]),
    ]);
    const r1 = await env.provider.converse(req());
    expect(JSON.parse(JSON.stringify(r1.opaque))).toEqual(r1.opaque); // plain JSON
    await env.provider.converse(req({ transcript: [turnOf(r1), resultsFor(r1)] }));
    expect(assistantBlocks(env.requests[1].body)[0]).toEqual({ reasoningContent: { redactedContent: data } });
  });

  it("drops the reasoning when the masked prompt before it changed", async () => {
    const env = bedrockWith([
      converse([reasoning("x", "SIG1"), use("tooluse_A1", { text: "a" })], "tool_use"),
      converse([{ text: "{}" }]),
    ]);
    const r1 = await env.provider.converse(req());
    await env.provider.converse(
      req({ userPrompt: "re-masked prompt", transcript: [turnOf(r1), resultsFor(r1)] }),
    );
    const blocks = assistantBlocks(env.requests[1].body);
    expect(blocks.some((b: Body) => b.reasoningContent)).toBe(false);
    expect(blocks).toEqual([
      { toolUse: { toolUseId: "tooluse_A1", name: "forensic_lookup", input: { text: "a" } } },
    ]);
  });

  it("drops reasoning the caller withholds, and an echo across models", async () => {
    const env = bedrockWith([
      converse([reasoning("saw 8.8.8.8", "SIG1"), use("tooluse_A1", { text: "a" })], "tool_use"),
      converse([{ text: "{}" }]),
    ]);
    const r1 = await env.provider.converse(req());
    const transcript = [turnOf(r1), resultsFor(r1)];
    const withhold = (t: string) => t.includes("8.8.8.8");
    expect(env.provider.echoedReadableText(req({ transcript, withhold }))).toEqual([]);
    const other = bedrockWith([converse([{ text: "{}" }])], { model: "us.anthropic.claude-opus-4-6-v1" });
    expect(other.provider.echoedReadableText(req({ transcript }))).toEqual([]);
  });
});

describe("Bedrock converse errors", () => {
  it("raises ToolsUnsupportedError only for an explicit no-tool-use refusal", async () => {
    const no = bedrockWith([awsError(400, "ValidationException", "This model doesn't support tool use.")]);
    await expect(no.provider.converse(req())).rejects.toBeInstanceOf(ToolsUnsupportedError);
    const schema = bedrockWith([
      awsError(
        400,
        "ValidationException",
        "The value at toolConfig.tools.0.toolSpec.inputSchema.json is invalid",
      ),
    ]);
    const err = await schema.provider.converse(req()).catch((e: unknown) => e);
    expect(err).not.toBeInstanceOf(ToolsUnsupportedError);
    expect(err).toBeInstanceOf(ProviderError);
  });

  it("raises ThinkingBindingError for a refused reasoning block", async () => {
    const env = bedrockWith([
      awsError(400, "ValidationException", "messages.1.content.0: Invalid `signature` in `thinking` block"),
    ]);
    await expect(env.provider.converse(req())).rejects.toBeInstanceOf(ThinkingBindingError);
  });

  it("marks account errors as not about tools", async () => {
    const env = bedrockWith([awsError(429, "ThrottlingException", "slow down")]);
    await expect(env.provider.converse(req())).rejects.toMatchObject({
      kind: "rate_limit",
      notAboutTools: true,
    });
  });

  it("never runs a cut-off or malformed tool call", async () => {
    const cut = bedrockWith([converse([use("tooluse_A1", { text: "a" })], "max_tokens")]);
    await expect(cut.provider.converse(req())).rejects.toMatchObject({ kind: "output_limit" });
    const bad = bedrockWith([converse([use("tooluse_A1", { text: "a" })], "malformed_tool_use")]);
    const err = (await bad.provider.converse(req()).catch((e: unknown) => e)) as ProviderError;
    expect(err.kind).toBe("other");
    expect(err.usage).toEqual({ inputTokens: 10, outputTokens: 5 });
  });
});
