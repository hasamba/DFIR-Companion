// AWS Bedrock Converse mapping for one tool-calling turn (#3112): the request built from a
// ConverseRequest, and the reply parsed into a ConverseResult.
//
// Vendor rules (Bedrock user guide: "Tool use", "Converse API", and the Claude "Extended thinking" and
// "Adaptive thinking" pages):
//   - tools are `toolConfig.tools[{toolSpec:{name, description, inputSchema:{json}}}]`; toolConfig must be
//     present whenever the messages hold toolUse/toolResult blocks. Converse has no "none" choice.
//   - results go back as `toolResult` blocks in one user message, matched by `toolUseId`
//     ([a-zA-Z0-9_-]+, at most 64 characters). `status` is documented for Claude and Nova only.
//   - Claude 5+ models think adaptively by default, and the reasoning blocks of the current tool-use
//     turn must come back unmodified and in place; a reasoning block is bound to everything before it.
// So, like the Anthropic adapter, the reply's blocks are kept in ORIGINAL order (as Anthropic-shaped
// blocks, so anthropicEcho's prefix-fingerprint and drop rules apply unchanged) with a fingerprint of
// what was sent before them. Redacted reasoning is stored as base64 so the opaque value is plain JSON.
import {
  type AnthropicBlock,
  type AnthropicOpaque,
  echoAssistantTurn,
  isThinkingBlock,
  prefixFingerprint,
  TEXT_JOIN,
} from "./anthropicEcho.js";
import type { ProviderUsage } from "./provider.js";
import type { ConverseRequest, ConverseResult, ToolCall, ToolTurn } from "./toolCalling.js";
import { syntheticId } from "./toolCalling.js";
import { isBedrockNova } from "./bedrockModels.js";

const NOVA_ROOT_KEYS = new Set(["type", "properties", "required"]);

/** The tool's JSON Schema; Nova gets only the root fields it supports (Watson validates arguments itself). */
function toolSchema(schema: Record<string, unknown>, model: string): Record<string, unknown> {
  if (!isBedrockNova(model)) return schema;
  return Object.fromEntries(Object.entries(schema).filter(([k]) => NOVA_ROOT_KEYS.has(k)));
}

/** A Converse content block, in the SDK's input/output shape (only the members this adapter uses). */
export type ConverseBlock = {
  text?: string;
  image?: { format: string; source: { bytes: Uint8Array } };
  toolUse?: { toolUseId?: string; name?: string; input?: unknown };
  toolResult?: { toolUseId: string; content: { text: string }[]; status?: "success" | "error" };
  reasoningContent?: { reasoningText?: { text?: string; signature?: string }; redactedContent?: Uint8Array };
  [key: string]: unknown;
};

export interface ConverseMessage {
  role: "user" | "assistant";
  content: ConverseBlock[];
}

export interface ConverseUsageWire {
  inputTokens?: number;
  outputTokens?: number;
  cacheReadInputTokens?: number;
  cacheWriteInputTokens?: number;
}

/** Claude-shaped blocks under the "bedrock" tag: only this adapter echoes them. */
export type BedrockOpaque = AnthropicOpaque & { p: "bedrock" };

/** The line a "none" send adds after the last tool results: Converse cannot forbid a tool call. */
export const NO_TOOLS_LINE = "Do not call any tool now. Answer with what you already have.";

const WIRE_ID = /^[A-Za-z0-9_-]{1,64}$/;

/** Bedrock's toolResult.status is documented for Anthropic Claude and Amazon Nova models only. */
export function acceptsToolStatus(model: string): boolean {
  return /anthropic\.claude|amazon\.nova/i.test(model);
}

export function bedrockUsage(u: ConverseUsageWire | undefined): ProviderUsage | undefined {
  // inputTokens excludes cache reads and writes (docs: prompt-caching.html), as on the Anthropic API.
  return (
    u && {
      ...(u.inputTokens !== undefined ? { inputTokens: u.inputTokens } : {}),
      ...(u.outputTokens !== undefined ? { outputTokens: u.outputTokens } : {}),
      ...(u.cacheWriteInputTokens ? { cacheCreationTokens: u.cacheWriteInputTokens } : {}),
      ...(u.cacheReadInputTokens ? { cacheReadTokens: u.cacheReadInputTokens } : {}),
    }
  );
}

// ── Anthropic-shaped block <-> Converse block ──────────────────────────────────────────────────

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");

/** One reply block as an Anthropic-shaped block, or undefined for a block this adapter does not know. */
function toAnthropic(block: ConverseBlock): AnthropicBlock | undefined {
  if (typeof block.text === "string") return { type: "text", text: block.text };
  if (block.toolUse) {
    const t = block.toolUse;
    return { type: "tool_use", id: t.toolUseId, name: t.name, input: t.input };
  }
  const r = block.reasoningContent;
  if (r?.reasoningText) {
    const { text, signature } = r.reasoningText;
    return { type: "thinking", thinking: text ?? "", ...(signature ? { signature } : {}) };
  }
  if (r?.redactedContent) return { type: "redacted_thinking", data: b64(r.redactedContent) };
  return undefined;
}

function toolResultBlock(b: AnthropicBlock, status: boolean): ConverseBlock {
  const error = b.is_error === true;
  return {
    toolResult: {
      toolUseId: String(b.tool_use_id),
      content: [{ text: String(b.content ?? "") }],
      ...(status ? { status: error ? "error" : "success" } : {}),
    },
  };
}

function toConverse(b: AnthropicBlock, status: boolean): ConverseBlock | undefined {
  switch (b.type) {
    case "text":
      return { text: String(b.text ?? "") };
    case "tool_use":
      return { toolUse: { toolUseId: String(b.id), name: String(b.name ?? ""), input: b.input ?? {} } };
    case "tool_result":
      return toolResultBlock(b, status);
    case "thinking":
      return {
        reasoningContent: {
          reasoningText: {
            text: String(b.thinking ?? ""),
            ...(typeof b.signature === "string" ? { signature: b.signature } : {}),
          },
        },
      };
    case "redacted_thinking":
      return { reasoningContent: { redactedContent: new Uint8Array(Buffer.from(String(b.data), "base64")) } };
    default:
      return undefined;
  }
}

function toolResults(turn: Extract<ToolTurn, { role: "tool" }>): AnthropicBlock[] {
  return turn.results.map((r) => ({
    type: "tool_result",
    tool_use_id: r.id,
    // A model without a status field still learns the lookup failed.
    content: r.isError ? `Error: ${r.content}` : r.content,
    ...(r.isError ? { is_error: true } : {}),
  }));
}

// ── Request ──────────────────────────────────────────────────────────────────────────────────

export interface BedrockToolBody {
  system: { text: string }[];
  messages: ConverseMessage[];
  toolConfig?: { tools: unknown[]; toolChoice?: { auto: Record<string, never> } };
  /** Fingerprint of everything sent before the reply; goes into the reply's opaque value. */
  prefixHash: string;
}

/**
 * The Converse request for one tool turn. `binding` is the model and thinking settings, so a
 * transcript carried to another model or mode drops the old reasoning instead of sending it on.
 */
export function bedrockToolBody(req: ConverseRequest, model: string, binding: unknown): BedrockToolBody {
  const tools = req.tools.map((t) => ({
    toolSpec: {
      name: t.name,
      description: t.description,
      inputSchema: { json: toolSchema(t.parameters, model) },
    },
  }));
  const system = [{ text: req.systemPrompt }];
  const shaped: { role: "user" | "assistant"; content: AnthropicBlock[] }[] = [
    { role: "user", content: [{ type: "text", text: req.userPrompt }] },
  ];
  const fingerprint = () => prefixFingerprint({ provider: "bedrock", binding }, system, tools, shaped);
  for (const turn of req.transcript) {
    if (turn.role === "tool") shaped.push({ role: "user", content: toolResults(turn) });
    else
      shaped.push({
        role: "assistant",
        content: echoAssistantTurn(turn, fingerprint(), req.withhold, "bedrock"),
      });
  }
  const none = req.toolChoice === "none";
  // "none": the instruction goes at the very end, so no earlier reasoning is unbound — inside the last
  // tool result's text when the turn is tool results (some models refuse text beside toolResult
  // blocks), else as text. It is part of the reply's fingerprint: a later send without it drops the
  // reply's reasoning.
  if (none) shaped[shaped.length - 1] = withNoToolsLine(shaped[shaped.length - 1]);
  const prefixHash = fingerprint();
  const status = acceptsToolStatus(model);
  const messages: ConverseMessage[] = shaped.map((m) => ({
    role: m.role,
    content: m.content.map((b) => toConverse(b, status)).filter((b): b is ConverseBlock => !!b),
  }));
  const hasToolBlocks = req.transcript.length > 0;
  const toolConfig = !none
    ? { tools, toolChoice: { auto: {} as Record<string, never> } }
    : hasToolBlocks
      ? { tools }
      : undefined;
  return { system, messages, ...(toolConfig ? { toolConfig } : {}), prefixHash };
}

function withNoToolsLine(m: { role: "user" | "assistant"; content: AnthropicBlock[] }) {
  const lastResult = m.content.map((b) => b.type).lastIndexOf("tool_result");
  if (lastResult < 0) return { ...m, content: [...m.content, { type: "text", text: NO_TOOLS_LINE }] };
  const content = m.content.map((b, i) =>
    i === lastResult ? { ...b, content: `${String(b.content ?? "")}\n\n${NO_TOOLS_LINE}` } : b,
  );
  return { ...m, content };
}

/** The readable reasoning a built request echoes: what converse() would send, after every drop. */
export function bedrockEchoedText(body: Pick<BedrockToolBody, "messages">): string[] {
  return body.messages
    .filter((m) => m.role === "assistant")
    .flatMap((m) => m.content)
    .map((b) => b.reasoningContent?.reasoningText?.text)
    .filter((t): t is string => typeof t === "string" && t !== "");
}

// ── Reply ────────────────────────────────────────────────────────────────────────────────────

function plainInput(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

// Every toolUse gets a present, unique, wire-safe id: results are matched back by it. A repaired id
// or an unknown block means the stored turn differs from what the model sent, so reasoning after that
// point would be bound to content that never existed: it is not stored (`kept`).
function repairBlocks(
  raw: ConverseBlock[],
  salt?: string,
): { blocks: AnthropicBlock[]; kept: AnthropicBlock[] } {
  const seen = new Set<string>();
  const blocks: AnthropicBlock[] = [];
  const kept: AnthropicBlock[] = [];
  let altered = false;
  raw.forEach((item, i) => {
    const b = item && typeof item === "object" ? toAnthropic(item) : undefined;
    if (!b) {
      altered = true;
      return;
    }
    let out = b;
    if (b.type === "tool_use") {
      const vendor = typeof b.id === "string" && WIRE_ID.test(b.id) && !seen.has(b.id) ? b.id : undefined;
      let id = vendor ?? syntheticId("tooluse_dfir_", i, salt);
      while (seen.has(id)) id = `${id}_`;
      seen.add(id);
      if (id !== b.id) {
        out = { ...b, id };
        altered = true;
      }
    }
    blocks.push(out);
    if (!(altered && isThinkingBlock(out))) kept.push(out);
  });
  return { blocks, kept };
}

/** A reply's content as tool calls or final text. Stop reasons are already handled by the caller. */
export function parseBedrockTurn(
  content: ConverseBlock[],
  prefixHash: string,
  salt?: string,
): Omit<ConverseResult, "usage"> {
  const { blocks, kept } = repairBlocks(content, salt);
  const text = blocks
    .filter((b) => b.type === "text")
    .map((b) => String(b.text ?? ""))
    .join(TEXT_JOIN);
  const calls: ToolCall[] = blocks
    .filter((b) => b.type === "tool_use")
    .map((b) => ({ id: String(b.id), name: String(b.name ?? ""), input: plainInput(b.input) }));
  const opaqueText = kept
    .filter((b) => b.type === "thinking" && typeof b.thinking === "string" && b.thinking !== "")
    .map((b) => b.thinking as string);
  const opaque: BedrockOpaque | undefined = kept.some(isThinkingBlock)
    ? { p: "bedrock", v: 1, prefixHash, blocks: kept }
    : undefined;
  return { text, calls, ...(opaque ? { opaque } : {}), ...(opaqueText.length ? { opaqueText } : {}) };
}
