import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import express, { type Express } from "express";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import { MAX_BODY_ITEMS, bodyItemLimit, exceedsItemLimit } from "../../src/http/bodyItemLimit.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const OVER = MAX_BODY_ITEMS + 1;
const zeros = (n: number) => Array<number>(n).fill(0);

describe("exceedsItemLimit", () => {
  it("counts list items and object fields at every depth", () => {
    // 2 fields + 3 items + 1 field = 6
    const body = { a: [1, 2, { b: 1 }], c: "x" };
    expect(exceedsItemLimit(body, 6)).toBe(false);
    expect(exceedsItemLimit(body, 5)).toBe(true);
  });

  it("stops oversized lists, objects and nested lists", () => {
    expect(exceedsItemLimit(zeros(11), 10)).toBe(true);
    expect(exceedsItemLimit(Object.fromEntries(zeros(11).map((_, i) => [`k${i}`, 0])), 10)).toBe(true);
    expect(exceedsItemLimit([zeros(6), zeros(6)], 10)).toBe(true);
  });

  it("does not limit plain values, long text or an empty body", () => {
    for (const body of [undefined, null, 5, true, "x".repeat(1000), {}, []]) {
      expect(exceedsItemLimit(body, 10)).toBe(false);
    }
  });

  it("handles very deep nesting without exhausting the call stack", () => {
    let deep: unknown = 0;
    for (let i = 0; i < 100_000; i += 1) deep = [deep];
    expect(exceedsItemLimit(deep, 1_000_000)).toBe(false);
    expect(exceedsItemLimit(deep, 1000)).toBe(true);
  });
});

describe("bodyItemLimit middleware", () => {
  function app(): Express {
    const server = express();
    server.use(express.json({ limit: "20mb" }));
    server.use(bodyItemLimit);
    server.use((_req, res) => res.json({ reached: true }));
    return server;
  }

  it("refuses an oversized body with a clear message and accepts one at the limit", async () => {
    const refused = await request(app()).post("/any").send(zeros(OVER));
    expect(refused.status).toBe(413);
    expect((refused.body as { error: string }).error).toContain("250,000");
    expect((await request(app()).post("/any").send(zeros(MAX_BODY_ITEMS))).status).toBe(200);
  });

  it("leaves the evidence routes alone", async () => {
    for (const path of [
      "/cases/c1/push",
      "/cases/c1/push/",
      "/CASES/c1/PUSH",
      "/cases/c1/import",
      "/cases/c1/import-siem",
    ]) {
      expect((await request(app()).post(path).send(zeros(OVER))).status, path).toBe(200);
    }
  });

  it("does not exempt look-alike paths", async () => {
    for (const path of [
      "/cases/c1/push/jira/bulk",
      "/cases/c1/push-token/generate",
      "/x/cases/c1/push",
      "/cases/c1/important",
    ]) {
      expect((await request(app()).post(path).send(zeros(OVER))).status, path).toBe(413);
    }
    expect((await request(app()).put("/cases/c1/push").send(zeros(OVER))).status).toBe(413);
  });
});

describe("the real app", () => {
  let root = "";
  afterEach(async () => {
    if (root) await rm(root, { recursive: true, force: true, maxRetries: 5 });
  });

  it("applies the limit before a route validates the body", async () => {
    root = await mkdtemp(join(tmpdir(), "dfir-item-limit-"));
    const app = createApp(new CaseStore(root));
    const refused = await request(app)
      .post("/captures")
      .send({ items: zeros(OVER) });
    expect(refused.status).toBe(413);
    // A small bad body still gets the route's own answer.
    expect(
      (
        await request(app)
          .post("/captures")
          .send({ items: [0] })
      ).status,
    ).not.toBe(413);
  });
});
