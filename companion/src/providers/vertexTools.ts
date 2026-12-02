// Vertex AI tool turns over the OpenAI-compatible endpoint (#3155).
//
// Vendor rules (Vertex AI "Thought signatures", Chat Completions section):
//   - Gemini 3+ returns `tool_calls[i].extra_content.google.thought_signature` (only on the first of
//     parallel calls) and wants it back unchanged, in order; a missing one is HTTP 400.
//   - changed history may carry the documented dummy `skip_thought_signature_validator` instead.
// So `opaque` keeps each call's id, name, canonical arguments and signature. On the next send the real
// signatures go back only when the assistant turn's calls are exactly the ones Vertex sent (same ids,
// order and arguments); otherwise the first call carries the dummy one, as the native Gemini adapter
// does. Tool turns send no JSON mode (preview-only with function calling on Gemini 3) and the tool
// schemas are cut to Gemini's Schema fields.
import type { ConverseRequest, ConverseResult } from "./toolCalling.js";
import type { ChatMessageWire, WireToolCall } from "./openaiTools.js";
import { canonical } from "./anthropicEcho.js";
import { geminiSchema } from "./geminiSchema.js";

export const SKIP_SIGNATURE = "skip_thought_signature_validator";

type VertexWireCall = WireToolCall & { extra_content?: { google?: { thought_signature?: unknown } } };

interface SignedCall {
  id: string;
  name: string;
  args: string;
  sig?: string;
}

interface VertexOpaque {
  p: "vertex";
  v: 1;
  model: string;
  calls: SignedCall[];
}

function readOpaque(value: unknown, model: string): VertexOpaque | undefined {
  const o = value as Partial<VertexOpaque> | null | undefined;
  return o && o.p === "vertex" && o.v === 1 && o.model === model && Array.isArray(o.calls)
    ? (o as VertexOpaque)
    : undefined;
}

function signatureOf(w: VertexWireCall): string | undefined {
  const sig = w.extra_content?.google?.thought_signature;
  return typeof sig === "string" && sig ? sig : undefined;
}

function withSignature(w: VertexWireCall, sig: string): VertexWireCall {
  return { ...w, extra_content: { google: { thought_signature: sig } } };
}

function argsKey(raw: unknown): string {
  try {
    return canonical(JSON.parse(String(raw)));
  } catch {
    return `\u0000${String(raw)}`;
  }
}

function sameCalls(orig: SignedCall[], sent: VertexWireCall[]): boolean {
  return (
    orig.length === sent.length &&
    orig.every(
      (o, i) =>
        o.id === sent[i].id &&
        o.name === sent[i].function?.name &&
        o.args === argsKey(sent[i].function?.arguments),
    )
  );
}

function signMessage(m: Record<string, unknown>, opaque: unknown, model: string): Record<string, unknown> {
  const op = readOpaque(opaque, model);
  const sent = m.tool_calls as VertexWireCall[] | undefined;
  if (!op || !sent?.length || !op.calls.some((c) => c.sig)) return m;
  if (sameCalls(op.calls, sent)) {
    return {
      ...m,
      tool_calls: sent.map((w, i) => (op.calls[i].sig ? withSignature(w, op.calls[i].sig) : w)),
    };
  }
  return { ...m, tool_calls: [withSignature(sent[0], SKIP_SIGNATURE), ...sent.slice(1)] };
}

function geminiTools(tools: unknown): unknown {
  if (!Array.isArray(tools)) return tools;
  return tools.map((t: { function?: { parameters?: unknown } }) =>
    t.function ? { ...t, function: { ...t.function, parameters: geminiSchema(t.function.parameters) } } : t,
  );
}

/** The OpenAI tool body made Vertex-ready: no JSON mode, Gemini schemas, signatures echoed. */
export function vertexToolBody(
  body: Record<string, unknown>,
  req: ConverseRequest,
  model: string,
): Record<string, unknown> {
  const { response_format: _json, ...rest } = body;
  const assistants = req.transcript.filter((t) => t.role === "assistant");
  let at = 0;
  const messages = ((rest.messages ?? []) as Record<string, unknown>[]).map((m) =>
    m.role === "assistant" ? signMessage(m, assistants[at++]?.opaque, model) : m,
  );
  return { ...rest, tools: geminiTools(rest.tools), messages };
}

/** The parsed turn, with the reply's thought signatures kept in `opaque`. */
export function withVertexSignatures(
  message: ChatMessageWire,
  turn: Omit<ConverseResult, "usage">,
  model: string,
): Omit<ConverseResult, "usage"> {
  const wire = (message.tool_calls ?? []).filter((w) => w && typeof w === "object") as VertexWireCall[];
  const sigs = wire.map(signatureOf);
  if (!sigs.some(Boolean) || wire.length !== turn.calls.length) return turn;
  const opaque: VertexOpaque = {
    p: "vertex",
    v: 1,
    model,
    calls: turn.calls.map((c, i) => ({
      id: c.id,
      name: c.name,
      args: canonical(c.input),
      ...(sigs[i] ? { sig: sigs[i] } : {}),
    })),
  };
  return { ...turn, opaque };
}
