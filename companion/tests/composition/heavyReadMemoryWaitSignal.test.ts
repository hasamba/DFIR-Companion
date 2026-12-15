import { describe, it, expect, afterEach } from "vitest";
import express, { type Express, type Request, type Response } from "express";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  HeavyReadGate,
  READ_MEMORY_WAIT_HEADER,
  mountHeavyReadGate,
} from "../../src/composition/heavyReadGate.js";
import type { HeavyReadBudget } from "../../src/composition/heavyReadMemoryBudget.js";

// #3626: the dashboard's "loading in background" chip says when the server's case reads are waiting
// for memory. It learns that from a header on a light, ungated case read (never a new gated read):
// the gate's memoryWait is true while queued reads are held back by memory, not by the count cap.

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});

function stubBudget(costs: Record<string, number>, room: number): HeavyReadBudget & { room: number } {
  const b = {
    room,
    floor: (need: number) => need,
    describe: () => `room ${b.room}`,
    estimate: async (caseId: string) => {
      const cost = costs[caseId];
      if (cost === undefined) throw new Error("unknown case");
      return cost;
    },
    fits: (need: number, reserved: number) => need + reserved <= b.room,
    revision: async () => null,
    warmCost: () => undefined, // #3625: no kept copy here
  };
  return b;
}

function harness(gate: HeavyReadGate) {
  const app: Express = express();
  mountHeavyReadGate(app, gate);
  const order: string[] = [];
  const holds = new Map<string, ReturnType<typeof deferred>>();
  app.get("/cases/:id/state", async (req: Request, res: Response) => {
    const id = String(req.params.id);
    order.push(id);
    const hold = deferred();
    holds.set(id, hold);
    await hold.promise;
    res.status(200).json({ id });
  });
  app.get("/cases/:id/lock-status", (_req: Request, res: Response) => {
    res.status(200).json({ hasPassword: false });
  });
  return { app, order, holds };
}

async function listen(app: Express): Promise<number> {
  const server = http.createServer(app);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return (server.address() as AddressInfo).port;
}

function request(port: number, path: string, method = "GET") {
  return new Promise<{ status: number; wait: string | undefined }>((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, method, agent: false }, (res) => {
      res.resume();
      res.on("end", () => {
        const h = res.headers[READ_MEMORY_WAIT_HEADER.toLowerCase()];
        resolve({ status: res.statusCode ?? 0, wait: Array.isArray(h) ? h[0] : h });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

function background(port: number, path: string) {
  const reply = request(port, path);
  reply.catch(() => undefined);
  return reply;
}

async function until(check: () => boolean, ms = 3000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error("condition not reached");
    await new Promise((r) => setTimeout(r, 5));
  }
}

const limits = { concurrency: 4, queueLimit: 10, retryAfterSeconds: 2 };

describe("heavy read memory-wait signal (#3626)", () => {
  it("is off when nothing waits, on while a read waits for memory, off once the queue drains", async () => {
    const gate = new HeavyReadGate(limits, stubBudget({ a: 6, b: 6 }, 10));
    const h = harness(gate);
    const port = await listen(h.app);
    expect(gate.memoryWait).toBe(false);
    expect((await request(port, "/cases/a/lock-status")).wait).toBeUndefined();

    const a = background(port, "/cases/a/state");
    await until(() => h.order.length === 1);
    const b = background(port, "/cases/b/state"); // does not fit beside a
    await until(() => gate.memoryWait);
    expect(await request(port, "/cases/a/lock-status")).toEqual({ status: 200, wait: "1" });
    expect((await request(port, "/cases/a/lock-status", "HEAD")).wait).toBe("1");

    h.holds.get("a")!.resolve();
    await until(() => h.order.length === 2);
    expect(gate.memoryWait).toBe(false); // b runs; nothing is waiting
    expect((await request(port, "/cases/a/lock-status")).wait).toBeUndefined();
    h.holds.get("b")!.resolve();
    expect([(await a).status, (await b).status]).toEqual([200, 200]);
  });

  it("is off when reads wait only for the count cap, not for memory", async () => {
    const gate = new HeavyReadGate({ ...limits, concurrency: 1 }, stubBudget({ a: 1, b: 1 }, 100));
    const h = harness(gate);
    const port = await listen(h.app);
    const a = background(port, "/cases/a/state");
    await until(() => h.order.length === 1);
    const b = background(port, "/cases/b/state");
    await until(() => gate.waiting === 1);
    await new Promise((r) => setTimeout(r, 50));
    expect(gate.memoryWait).toBe(false);
    expect((await request(port, "/cases/a/lock-status")).wait).toBeUndefined();
    h.holds.get("a")!.resolve();
    await until(() => h.order.length === 2);
    h.holds.get("b")!.resolve();
    expect([(await a).status, (await b).status]).toEqual([200, 200]);
  });

  it("is off again once the waiting read's client leaves", async () => {
    const gate = new HeavyReadGate(limits, stubBudget({ a: 6, b: 6 }, 10));
    const h = harness(gate);
    const port = await listen(h.app);
    const a = background(port, "/cases/a/state");
    await until(() => h.order.length === 1);
    const req = http.request({ host: "127.0.0.1", port, path: "/cases/b/state", agent: false });
    req.on("error", () => undefined);
    req.end();
    await until(() => gate.memoryWait);
    req.destroy();
    await until(() => gate.waiting === 0);
    expect(gate.memoryWait).toBe(false);
    h.holds.get("a")!.resolve();
    expect((await a).status).toBe(200);
  });

  it("stays on after the gate gives up waiting for memory, and clears once a read starts again", async () => {
    const budget = stubBudget({ big: 50 }, 10);
    budget.floor = (need: number) => need * 0.4; // floor 20 never fits in 10
    const gate = new HeavyReadGate({ ...limits, idleHoldMs: 100, memoryGiveUpMs: 400 }, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    expect((await request(port, "/cases/big/state")).status).toBe(503); // given up after the deadline
    expect(gate.waiting).toBe(0);
    expect(gate.memoryWait).toBe(true);
    expect((await request(port, "/cases/big/lock-status")).wait).toBe("1");
    budget.room = 1_000; // memory came back
    const next = background(port, "/cases/big/state");
    await until(() => h.order.length === 1);
    expect(gate.memoryWait).toBe(false);
    expect((await request(port, "/cases/big/lock-status")).wait).toBeUndefined();
    h.holds.get("big")!.resolve();
    expect((await next).status).toBe(200);
  });

  it("never marks a gated read's own answer, and a gate without a budget never waits for memory", async () => {
    const gate = new HeavyReadGate(limits);
    const h = harness(gate);
    const port = await listen(h.app);
    const a = background(port, "/cases/a/state");
    await until(() => h.order.length === 1);
    expect(gate.memoryWait).toBe(false);
    h.holds.get("a")!.resolve();
    expect((await a).wait).toBeUndefined();
  });
});
