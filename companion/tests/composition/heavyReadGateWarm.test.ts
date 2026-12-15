import { describe, it, expect, afterEach } from "vitest";
import express, { type Express, type Request, type Response } from "express";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  HEAVY_READ_NO_MEMORY_ERROR,
  HeavyReadGate,
  mountHeavyReadGate,
} from "../../src/composition/heavyReadGate.js";
import {
  HEAVY_READ_BUDGET_RECHECK_MS,
  type HeavyReadBudget,
} from "../../src/composition/heavyReadMemoryBudget.js";
import { beforeWholeCaseBuild } from "../../src/analysis/wholeCaseLoadLimit.js";

// #3625: the warm charge. A read whose kept case copy is held is charged only what it builds on top;
// with nothing running it starts alone at once instead of waiting the idle hold. If the guess was wrong
// and it has to build the case, that build waits for the read's floor first. The budget is stubbed.

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

const servers: http.Server[] = [];
const requests: http.ClientRequest[] = [];
afterEach(async () => {
  for (const req of requests.splice(0)) req.destroy();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});

interface StubBudget extends HeavyReadBudget {
  room: number;
  /** caseId -> warm charge; a case not listed has no kept copy. */
  warm: Record<string, number>;
  /** The revision a read takes; the kept copies are at "rev". */
  rev: string;
}

/** Each case's estimate comes from `costs`; its floor is a tenth of it. */
function stubBudget(
  costs: Record<string, number>,
  room: number,
  warm: Record<string, number> = {},
): StubBudget {
  const b: StubBudget = {
    room,
    warm,
    rev: "rev",
    floor: (need) => need / 10,
    describe: () => `room ${b.room}`,
    estimate: async (caseId) => costs[caseId] ?? 0,
    fits: (need, reserved) => need + reserved <= b.room,
    revision: async () => b.rev,
    warmCost: (caseId, _path, revision) => (revision === "rev" ? b.warm[caseId] : undefined),
  };
  return b;
}

/**
 * Two gated paths: /hypotheses (a warm-listed panel) and /state. Each holds until released;
 * /hypotheses?build=1 first asks for a whole-case build, as a cache miss would.
 */
function harness(gate: HeavyReadGate) {
  const app: Express = express();
  mountHeavyReadGate(app, gate);
  const order: string[] = [];
  const holds = new Map<string, ReturnType<typeof deferred>>();
  const handler = (name: string) => async (req: Request, res: Response) => {
    const id = `${name}:${req.params.id}`;
    order.push(id);
    try {
      if (req.query.build) await beforeWholeCaseBuild();
      order.push(`${id}:built`);
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
    const hold = deferred();
    holds.set(id, hold);
    await hold.promise;
    res.status(200).json({ id });
  };
  app.get("/cases/:id/hypotheses", handler("hyp"));
  app.get("/cases/:id/state", handler("state"));
  return { app, order, holds };
}

async function listen(app: Express): Promise<number> {
  const server = http.createServer(app);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return (server.address() as AddressInfo).port;
}

function get(port: number, path: string) {
  const reply = new Promise<{ status: number; body: string }>((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, agent: false }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });
    req.on("error", reject);
    req.end();
    requests.push(req);
  });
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

const limits = {
  concurrency: 4,
  queueLimit: 10,
  retryAfterSeconds: 2,
  idleHoldMs: 60_000,
  memoryGiveUpMs: 120_000,
};

describe("heavy read gate: the warm charge (#3625)", () => {
  it("a read whose kept copy is held starts at once, without the idle hold", async () => {
    const gate = new HeavyReadGate(limits, stubBudget({ big: 50 }, 10, { big: 1 }));
    const h = harness(gate);
    const port = await listen(h.app);
    const r = get(port, "/cases/big/hypotheses");
    await until(() => h.order.includes("hyp:big:built"), 1000);
    h.holds.get("hyp:big")!.resolve();
    expect((await r).status).toBe(200);
  });

  it("without a kept copy, or when its warm charge does not fit, the read still waits the hold", async () => {
    const gate = new HeavyReadGate(limits, stubBudget({ big: 50, other: 50 }, 10, { other: 20 }));
    const h = harness(gate);
    const port = await listen(h.app);
    void get(port, "/cases/big/hypotheses");
    void get(port, "/cases/other/hypotheses");
    await new Promise((r) => setTimeout(r, 3 * HEAVY_READ_BUDGET_RECHECK_MS));
    expect(h.order).toEqual([]);
    expect(gate.waiting).toBe(2);
  });

  it("a warm read runs alone: a read that would fit beside it waits until it finishes", async () => {
    const budget = stubBudget({ big: 50, small: 1 }, 10, { big: 1 });
    const gate = new HeavyReadGate(limits, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    const warm = get(port, "/cases/big/hypotheses");
    await until(() => h.order.includes("hyp:big:built"));
    const small = get(port, "/cases/small/state");
    await until(() => gate.waiting === 1);
    expect(h.order).not.toContain("state:small");
    h.holds.get("hyp:big")!.resolve();
    await warm;
    await until(() => h.order.includes("state:small:built"));
    h.holds.get("state:small")!.resolve();
    expect((await small).status).toBe(200);
  });

  it("a warm read starts ahead of a head waiting for memory; the head's hold is not restarted", async () => {
    const budget = stubBudget({ big: 50, cold: 50 }, 10, { big: 1 });
    const hold = 600;
    const gate = new HeavyReadGate({ ...limits, idleHoldMs: hold }, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    const t0 = Date.now();
    const cold = get(port, "/cases/cold/state"); // estimate 50 > room 10, floor 5 fits after the hold
    await until(() => gate.waiting === 1);
    const warm = get(port, "/cases/big/hypotheses");
    await until(() => h.order.includes("hyp:big:built"));
    expect(h.order).not.toContain("state:cold");
    h.holds.get("hyp:big")!.resolve();
    await warm;
    await until(() => h.order.includes("state:cold:built"), 3000);
    // Within the original hold plus the recheck, not a second full hold after the warm read.
    expect(Date.now() - t0).toBeLessThan(hold + 4 * HEAVY_READ_BUDGET_RECHECK_MS);
    h.holds.get("state:cold")!.resolve();
    expect((await cold).status).toBe(200);
  });

  it("a warm read that must build the case waits until its floor fits, then builds", async () => {
    const budget = stubBudget({ big: 50 }, 4, { big: 1 }); // floor 5 does not fit in 4
    const gate = new HeavyReadGate(limits, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    const r = get(port, "/cases/big/hypotheses?build=1");
    await until(() => h.order.includes("hyp:big"));
    await new Promise((res) => setTimeout(res, 2 * HEAVY_READ_BUDGET_RECHECK_MS));
    expect(h.order).not.toContain("hyp:big:built");
    budget.room = 6;
    await until(() => h.order.includes("hyp:big:built"), 3 * HEAVY_READ_BUDGET_RECHECK_MS);
    h.holds.get("hyp:big")!.resolve();
    expect((await r).status).toBe(200);
  });

  it("a warm read whose build never gets its floor fails after the give-up time", async () => {
    const budget = stubBudget({ big: 50 }, 4, { big: 1 });
    const gate = new HeavyReadGate({ ...limits, idleHoldMs: 100, memoryGiveUpMs: 1500 }, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    const r = await get(port, "/cases/big/hypotheses?build=1");
    expect(r.status).toBe(500);
    expect(JSON.parse(r.body).error).toBe(HEAVY_READ_NO_MEMORY_ERROR);
    expect(h.order).not.toContain("hyp:big:built");
    await until(() => gate.active === 0);
  });

  it("a build in a read admitted the ordinary way never waits for the guard", async () => {
    const gate = new HeavyReadGate(limits, stubBudget({ small: 1 }, 10, { small: 1 }));
    const h = harness(gate);
    const port = await listen(h.app);
    const r = get(port, "/cases/small/hypotheses?build=1"); // its estimate fits: shared, no guard
    await until(() => h.order.includes("hyp:small:built"), 500);
    h.holds.get("hyp:small")!.resolve();
    expect((await r).status).toBe(200);
  });

  it("a read started after a warm read never inherits its guard", async () => {
    // big: warm, its build never fits and fails at the give-up; small: queued behind it, fits, builds.
    const budget = stubBudget({ big: 50, small: 1 }, 4, { big: 1 });
    const gate = new HeavyReadGate({ ...limits, idleHoldMs: 100, memoryGiveUpMs: 1200 }, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    const warm = get(port, "/cases/big/hypotheses?build=1");
    await until(() => h.order.includes("hyp:big"));
    const plain = get(port, "/cases/small/state?build=1");
    expect((await warm).status).toBe(500);
    await until(() => h.order.includes("state:small:built"), 1000);
    h.holds.get("state:small")!.resolve();
    expect((await plain).status).toBe(200);
  });

  it("once a disproved warm guess has had its build let through, the next read is warm again", async () => {
    const budget = stubBudget({ big: 50 }, 6, { big: 1 }); // floor 5 fits: the build goes through
    const gate = new HeavyReadGate(limits, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    const first = get(port, "/cases/big/hypotheses?build=1");
    await until(() => h.order.includes("hyp:big:built"));
    budget.room = 4; // the floor no longer fits; the copy is "held" again per the hint
    h.holds.get("hyp:big")!.resolve();
    await first;
    // The guard let the build through, so the mark is gone: the next read is warm again.
    const second = get(port, "/cases/big/hypotheses");
    await until(() => h.order.filter((x) => x === "hyp:big:built").length === 2, 1000);
    h.holds.get("hyp:big")!.resolve();
    expect((await second).status).toBe(200);
  });

  it("while a warm guess is disproved and unresolved, reads of that case wait the ordinary way", async () => {
    const budget = stubBudget({ big: 50 }, 4, { big: 1 }); // the guarded build cannot get its floor
    const gate = new HeavyReadGate({ ...limits, memoryGiveUpMs: 60_000 }, budget);
    const h = harness(gate);
    const port = await listen(h.app);
    void get(port, "/cases/big/hypotheses?build=1"); // warm, then waits in its guard
    await until(() => h.order.includes("hyp:big"));
    h.order.length = 0;
    void get(port, "/cases/big/hypotheses");
    await until(() => gate.waiting === 1);
    await new Promise((r) => setTimeout(r, 2 * HEAVY_READ_BUDGET_RECHECK_MS));
    expect(h.order).toEqual([]);
  });

  it("a waiting read whose revision was taken before the copy was built retakes it, then goes warm", async () => {
    const budget = stubBudget({ big: 50, cold: 50 }, 10, { big: 1 });
    budget.rev = "before";
    const gate = new HeavyReadGate(limits, budget); // a 60 s hold: only a warm read can start
    const h = harness(gate);
    const port = await listen(h.app);
    void get(port, "/cases/cold/state");
    await until(() => gate.waiting === 1);
    const warm = get(port, "/cases/big/hypotheses"); // takes "before": no match, it queues
    await until(() => gate.waiting === 2);
    budget.rev = "rev"; // the case's revision now matches the kept copy
    await until(() => h.order.includes("hyp:big:built"), 3 * HEAVY_READ_BUDGET_RECHECK_MS);
    h.holds.get("hyp:big")!.resolve();
    expect((await warm).status).toBe(200);
  });
});
