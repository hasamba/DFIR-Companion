// What each of the routeBudgetReads test files checks, on its half of the GETs.
//
// GUARDRAIL: what a GET costs does not grow with the rows of the case it has nothing to do with.
//
// Two real servers hold one case each; the large one has 400 more unrelated evidence rows. Every GET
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
  part,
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
const every = allRoutes().filter((r) => isRead(r) && !isStatic(r));

export function budgetReads(index: number, of: number): void {
  const routes = part(every, index, of);
  const mine = new Set(routes.map((r) => r.key));
  const here = <T>(entries: Record<string, T>) =>
    Object.fromEntries(Object.entries(entries).filter(([k]) => mine.has(k)));

  describe(`work per GET against the size of the case, part ${index + 1}`, () => {
    let sides: Sides;
    let judged: Judged;

    beforeAll(async () => {
      sides = await startSides(true);
      judged = await walk(sides, routes);
    }, timeBudget(300_000));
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
      expect(against(here(ledger.routes), judged.grew, judged.again)).toEqual({
        unlisted: [],
        noLongerGrows: [],
      });
      for (const entry of Object.values(ledger.routes)) expect(ledger.why[entry.why]).toBeTruthy();
    });

    // A route nobody can ask is not measured: a new one needs a body in HINTS (routeContractSeed.ts).
    it("measures every route but the listed ones", () => {
      expect(judged.unjudged.sort()).toEqual(ledger.unjudged.filter((k) => mine.has(k)).sort());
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
      expect(ungated.sort()).toEqual(Object.keys(here(ledger.ungated)).sort());
    });
  });
}
