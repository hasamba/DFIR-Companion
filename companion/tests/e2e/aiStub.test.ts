import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startAiStub, type AiStub } from "./aiStub.js";

let stub: AiStub;

beforeAll(async () => {
  stub = await startAiStub();
});

afterAll(async () => {
  await stub.close();
});

describe("startAiStub", () => {
  it("answers chat completions in OpenAI shape", async () => {
    const res = await fetch(`${stub.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "stub", messages: [{ role: "user", content: "hi" }] }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { choices: { message: { content: string } }[] };
    expect(body.choices[0].message.content).toBeTypeOf("string");
    expect(body.choices[0].message.content.length).toBeGreaterThan(0);
  });

  it("replies with parseable JSON, because the pipeline parses every completion", async () => {
    const res = await fetch(`${stub.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "stub", messages: [{ role: "user", content: "synthesize" }] }),
    });
    const body = (await res.json()) as { choices: { message: { content: string } }[] };
    // pipeline.ts runs the reply through parseJsonLoose(); prose makes /synthesize answer 500.
    expect(() => JSON.parse(body.choices[0].message.content)).not.toThrow();
  });

  it("lists at least one model", async () => {
    const res = await fetch(`${stub.url}/v1/models`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { data: { id: string }[] };
    expect(body.data.length).toBeGreaterThan(0);
  });

  it("returns the same content for the same prompt", async () => {
    const ask = async (): Promise<string> => {
      const r = await fetch(`${stub.url}/v1/chat/completions`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "stub", messages: [{ role: "user", content: "same" }] }),
      });
      const b = (await r.json()) as { choices: { message: { content: string } }[] };
      return b.choices[0].message.content;
    };
    expect(await ask()).toBe(await ask());
  });

  it("404s an unknown route rather than hanging the caller", async () => {
    const res = await fetch(`${stub.url}/v1/embeddings`, { method: "POST", body: "{}" });
    expect(res.status).toBe(404);
  });

  it("binds loopback only, so a test run never listens on the network", async () => {
    expect(stub.url).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
  });
});

describe("request recording", () => {
  it("records each completion body and serves it back on /debug/requests", async () => {
    const marker = `MARKER-${Math.random().toString(36).slice(2)}`;
    await fetch(`${stub.url}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "stub", messages: [{ role: "user", content: `find ${marker}` }] }),
    });
    const res = await fetch(`${stub.url}/debug/requests`);
    expect(res.status).toBe(200);
    const bodies = (await res.json()) as string[];
    expect(bodies.some((b) => b.includes(marker))).toBe(true);
  });

  // Below the range the system gives to outgoing connections, so no parallel test can hold it (#4415).
  it("honors a fixed port when asked for one", async () => {
    const fixed = await startAiStub({ port: 4791 });
    try {
      expect(fixed.url).toBe("http://127.0.0.1:4791");
      const res = await fetch(`${fixed.url}/v1/models`);
      expect(res.status).toBe(200);
    } finally {
      await fixed.close();
    }
  });
});
