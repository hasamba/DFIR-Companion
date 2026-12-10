// #3503: the all-chains answer is written entry by entry. res.json built it as ONE string, and on a
// large case that string passed V8's maximum string length: the route answered 500 after minutes.
import { describe, it, expect } from "vitest";
import express from "express";
import request from "supertest";
import { sendAllIocChains } from "../../src/routes/iocProvenanceChainOne.js";
import type { IocProvenanceChain } from "../../src/analysis/iocProvenanceChain.js";

function chain(iocId: string, description: string): IocProvenanceChain {
  return {
    iocId,
    value: iocId,
    type: "ip",
    extraction: [{ eventId: "e1", timestamp: "2026-06-01T00:00:00Z", description, severity: "High" }],
    extractionTruncated: 0,
    extractionAuthoritative: false,
    enrichment: [],
    findings: [],
  };
}

function appFor(chains: Record<string, IocProvenanceChain>) {
  const app = express();
  app.get("/x", (_req, res) => void sendAllIocChains(res, chains));
  return app;
}

describe("sendAllIocChains (#3503)", () => {
  it("writes the same JSON object res.json would, ids and text escaped", async () => {
    const chains = {
      'a"b': chain('a"b', 'quote " backslash \\ newline \n </script>'),
      i2: chain("i2", "plain"),
    };
    const res = await request(appFor(chains)).get("/x");
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toMatch(/application\/json/);
    expect(JSON.parse(res.text)).toEqual(JSON.parse(JSON.stringify(chains)));
  });

  it("an empty case answers {}", async () => {
    const res = await request(appFor({})).get("/x");
    expect(res.text).toBe("{}");
  });

  it("an answer far past the socket buffer arrives whole, leaving no listeners behind", async () => {
    const big: Record<string, IocProvenanceChain> = {};
    for (let i = 0; i < 3000; i++) big[`ioc-${i}`] = chain(`ioc-${i}`, "x".repeat(1000));
    const counts: number[] = [];
    const app = express();
    app.get("/x", (_req, res) => {
      const closeBefore = res.listenerCount("close");
      void sendAllIocChains(res, big).then(() =>
        counts.push(res.listenerCount("drain"), res.listenerCount("close") - closeBefore),
      );
    });
    const res = await request(app).get("/x");
    expect(Object.keys(JSON.parse(res.text))).toHaveLength(3000);
    expect(counts).toEqual([0, 0]);
  });
});
