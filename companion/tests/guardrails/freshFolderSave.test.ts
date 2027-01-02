// GUARDRAIL: every store writes on a brand-new data folder.
//
// A data folder that has never been used holds no directory a store writes into, and a developer's
// machine has had them all for months. Here a new server gets one new case, and every document the
// route table can both GET and PUT is read and saved straight back. The pairs are read from the
// route table, so a new one is judged the day it lands.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { allRoutes, call, isCaseRoute } from "./routeContractHarness.js";

const routes = allRoutes();
const writes = new Set(routes.filter((r) => r.method === "PUT").map((r) => r.path));
/** Paths with both verbs and no parameter but the case. */
const PAIRS = routes.filter(
  (r) => r.method === "GET" && writes.has(r.path) && !/\/:/.test(r.path.replace(/^\/cases\/:id/, "")),
);

/** A save that met a missing folder, however the route words its refusal. */
const NO_FOLDER = /ENOENT|no such file or directory/i;

describe("a brand-new data folder", () => {
  let server: GuardServer;

  beforeAll(async () => {
    server = await startGuardServer({ sealed: true });
    const made = await call(server.base, {
      method: "POST",
      path: "/cases",
      body: { caseId: "fresh", name: "Invented", investigator: "alice" },
    });
    expect(made.status).toBeLessThan(300);
  }, timeBudget(60_000));
  afterAll(async () => server?.stop());

  it(
    "takes back every document it hands out",
    async () => {
      const failed: string[] = [];
      let saved = 0;
      for (const route of PAIRS) {
        const path = isCaseRoute(route) ? route.path.replace(":id", "fresh") : route.path;
        const read = await call(server.base, { method: "GET", path });
        if (read.status >= 300) continue;
        const answer = await call(server.base, {
          method: "PUT",
          path,
          body: JSON.parse(read.body) as unknown,
        });
        if (answer.status < 300) saved++;
        if (answer.status >= 500 || NO_FOLDER.test(answer.body))
          failed.push(`PUT ${route.path}: ${answer.status} ${answer.body.slice(0, 160)}`);
      }
      expect(failed).toEqual([]);
      expect(PAIRS.length).toBeGreaterThan(9);
      expect(saved, "documents the server took back").toBeGreaterThan(7);
    },
    timeBudget(60_000),
  );
});
