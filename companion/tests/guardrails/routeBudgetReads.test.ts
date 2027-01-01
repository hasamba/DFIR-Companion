// GUARDRAIL: what a GET costs does not grow with the rows of the case it has nothing to do with.
//
// Two real servers hold one case each; the large one has 700 more unrelated evidence rows. Every GET
// of the recorded route table (routeInventory.test.ts keeps it equal to the router) is asked of both,
// and what it made the server do is counted: whole-case loads, database rows and statements, bytes
// read from case files, bytes answered. Nothing is timed. A route that does more on the large case
// must be in route-budgets.json with a reason, and a listed growth that stops must be taken out.
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isHeavyReadPath } from "../../src/composition/heavyReadGate.js";
import { timeBudget } from "../helpers/poll.js";
import { allRoutes, isRead } from "./routeContractHarness.js";
import {
  against,
  FILLER,
  isStatic,
  startSides,
  walk,
  type Judged,
  type Ledger,
  type Sides,
} from "./routeBudgetHarness.js";

const ledger = JSON.parse(
  readFileSync(new URL("./route-budgets.json", import.meta.url), "utf8"),
) as Ledger & {
  ungated: Record<string, string>;
};
const routes = allRoutes().filter((r) => isRead(r) && !isStatic(r));

describe("work per GET against the size of the case", () => {
  let sides: Sides;
  let judged: Judged;

  beforeAll(async () => {
    sides = await startSides();
    judged = await walk(sides, routes);
  }, timeBudget(120_000));
  afterAll(async () => {
    await sides?.small.stop();
    await sides?.large.stop();
  });

  it("asks a large case that really holds the extra rows", async () => {
    const [small, large] = [await sides.small.rows(), await sides.large.rows()];
    const extra = FILLER.large - FILLER.small;
    expect(large.forensic - small.forensic).toBeGreaterThanOrEqual(extra);
    expect(large.super - small.super).toBeGreaterThanOrEqual(extra);
    expect(judged.loads.size).toBeGreaterThan(routes.length * 0.75);
  });

  it("costs no more on the large case, except where the ledger says why", () => {
    const listed = Object.fromEntries(Object.entries(ledger.routes).filter(([k]) => k.startsWith("GET ")));
    expect(against(listed, judged.grew)).toEqual({ unlisted: [], noLongerGrows: [] });
    for (const entry of Object.values(ledger.routes)) expect(ledger.why[entry.why]).toBeTruthy();
  });

  // A whole-case read that the heavy-read gate does not know runs unbounded beside every other one.
  it("loads a whole case only behind the heavy-read gate", () => {
    const ungated = [...judged.loads]
      .filter(([, loads]) => loads > 0)
      .map(([key]) => key)
      .filter((key) => {
        const path = key.slice("GET ".length).replace("/cases/:id", "").toLowerCase();
        return !isHeavyReadPath(path.replace(/:[a-z]+/g, "p"));
      });
    expect(ungated.sort()).toEqual(Object.keys(ledger.ungated).sort());
  });
});
