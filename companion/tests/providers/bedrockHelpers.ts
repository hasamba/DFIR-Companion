// A recording Smithy request handler for the REAL Bedrock Runtime SDK client (#3112): every request
// the SDK serializes and signs is captured, and canned Converse HTTP responses in their documented
// JSON shapes are returned. No network, no AWS account, dummy credentials only.
import { Readable } from "node:stream";
import { BedrockProvider, type BedrockOptions } from "../../src/providers/bedrock.js";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Body = any;

/** The serialized request the SDK hands its handler (the Smithy HttpRequest fields this test reads). */
export interface HttpRequest {
  method: string;
  hostname: string;
  path: string;
  headers: Record<string, string>;
  body?: unknown;
}

export interface Recorded {
  request: HttpRequest;
  body: Body;
}

export type Canned = { status?: number; headers?: Record<string, string>; json: unknown };

export function recordingHandler(responses: Canned[]) {
  const requests: Recorded[] = [];
  let i = 0;
  const handler = {
    async handle(request: HttpRequest, opts?: { abortSignal?: AbortSignal }) {
      if (opts?.abortSignal?.aborted)
        throw Object.assign(new Error("Request aborted"), { name: "AbortError" });
      const b = request.body;
      const raw =
        b instanceof Uint8Array
          ? Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("utf8")
          : typeof b === "string"
            ? b
            : "";
      const headers = Object.fromEntries(
        Object.entries(request.headers).map(([k, v]) => [k.toLowerCase(), v]),
      );
      requests.push({ request: { ...request, headers }, body: raw ? JSON.parse(raw) : undefined });
      const r = responses[Math.min(i++, responses.length - 1)];
      return {
        // The shape Smithy's HttpResponse.isInstance accepts.
        response: {
          statusCode: r.status ?? 200,
          reason: undefined,
          headers: { "content-type": "application/json", ...(r.headers ?? {}) },
          body: Readable.from([Buffer.from(JSON.stringify(r.json))]),
        },
      };
    },
    updateHttpClientConfig() {},
    httpHandlerConfigs() {
      return {};
    },
  };
  return { handler, requests };
}

export const DUMMY_CREDS = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "dummy-secret" };

export function bedrockWith(responses: Canned[], over: Partial<BedrockOptions> = {}) {
  const { handler, requests } = recordingHandler(responses);
  const provider = new BedrockProvider({
    model: "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
    region: "us-east-1",
    maxTokens: 1000,
    requestHandler: handler,
    credentials: DUMMY_CREDS,
    ...over,
  });
  return { provider, requests };
}

/** A documented Converse response body. */
export function converse(content: unknown[], stopReason = "end_turn", usage: Record<string, number> = {}) {
  return {
    json: {
      output: { message: { role: "assistant", content } },
      stopReason,
      usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15, ...usage },
      metrics: { latencyMs: 12 },
    },
  };
}

/** A modeled Bedrock error response (restJson1: error type header + message body). */
export function awsError(
  status: number,
  type: string,
  message: string,
  extra: Record<string, unknown> = {},
): Canned {
  return {
    status,
    headers: { "x-amzn-errortype": `${type}:http://internal.amazon.com/coral/` },
    json: { message, ...extra },
  };
}
