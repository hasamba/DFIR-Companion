// GUARDRAIL: a write that changes one item does not cost more because the case is larger, and what
// it pushes to open dashboards does not grow either.
//
// The two cases of routeBudgetReads.test.ts, one request per write route of a case, the same one to
// both, with a live-update socket held on each. Growth is listed in route-budgets.json with a reason;
// `push` may not be listed at all: a change is announced, never sent whole (#2615).
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { allRoutes, isCaseRoute, isRead } from "./routeContractHarness.js";
import { against, startSides, walk, type Ledger, type Sides } from "./routeBudgetHarness.js";

const ledger = JSON.parse(readFileSync(new URL("./route-budgets.json", import.meta.url), "utf8")) as Ledger;

/** Not a change of one item: these end or lock the case, start background work on all of it, or bring
 * in or take back a whole file. */
const NOT_ONE_ITEM =
  /^\/cases\/:id\/(delete|archive|restore|restore-backup|lock|unlock|password|status|ai-control|enrich-control|import[a-z0-9-]*|import\/(undo|redo))$/;
const routes = allRoutes().filter((r) => !isRead(r) && isCaseRoute(r) && !NOT_ONE_ITEM.test(r.path));

describe("work per one-item write against the size of the case", () => {
  let sides: Sides;
  beforeAll(async () => (sides = await startSides()), timeBudget(60_000));
  afterAll(async () => {
    await sides?.small.stop();
    await sides?.large.stop();
  });

  it(
    "costs no more on the large case, except where the ledger says why",
    async () => {
      const judged = await walk(sides, routes);
      const listed = Object.fromEntries(Object.entries(ledger.routes).filter(([k]) => !k.startsWith("GET ")));
      expect(against(listed, judged.grew)).toEqual({ unlisted: [], noLongerGrows: [] });
      expect([...judged.grew.values()].flat()).not.toContain("push");
      expect(judged.loads.size).toBeGreaterThan(90);
      // The socket really is listening.
      expect(sides.large.pushed()).toBeGreaterThan(0);
    },
    timeBudget(120_000),
  );
});
