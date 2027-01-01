// GUARDRAIL: identical reads sent together share their whole-case load.
//
// Every GET that loads a whole case is a heavy read (heavyReadGate.ts) or is listed as ungated in
// route-budgets.json, and routeBudgetReads.test.ts fails for a loading route in neither. Each one is
// asked eight times at once: eight loads of one case is the memory exhaustion #1915 was.
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { isHeavyReadPath } from "../../src/composition/heavyReadGate.js";
import { timeBudget } from "../helpers/poll.js";
import { allRoutes, isRead, succeeded, type Route } from "./routeContractHarness.js";
import { asking, startSide, type Side } from "./routeBudgetHarness.js";

const { ungated, unshared } = JSON.parse(
  readFileSync(new URL("./route-budgets.json", import.meta.url), "utf8"),
) as { ungated: Record<string, string>; unshared: Record<string, string> };
const CONCURRENT = 8;
const pathInCase = (r: Route): string =>
  r.path
    .replace("/cases/:id", "")
    .toLowerCase()
    .replace(/:[a-z]+/g, "p");
const loading = allRoutes().filter(
  (r) =>
    isRead(r) && r.path.startsWith("/cases/:id/") && (isHeavyReadPath(pathInCase(r)) || r.key in ungated),
);

describe(`${CONCURRENT} identical reads at once`, () => {
  let side: Side;
  beforeAll(async () => (side = await startSide(100)), timeBudget(60_000));
  afterAll(() => side?.stop());

  it(
    "share one whole-case load",
    async () => {
      const bad: string[] = [];
      let judged = 0;
      for (const route of loading) {
        await side.touch();
        for (const asked of asking(side, route)) {
          const one = await side.measure(asked);
          if (!succeeded({ status: one.status, headers: {}, body: "" })) continue;
          if (one.work.loads) {
            judged++;
            await side.touch();
            const { work } = await side.burst(asked, CONCURRENT);
            // One load reading and one queued behind it (reports/stateLoadGate.ts), per load made.
            if (work.loads > one.work.loads * 2) bad.push(route.key);
          }
          break;
        }
      }
      expect(bad.sort()).toEqual(Object.keys(unshared).sort());
      expect(judged).toBeGreaterThan(50);
    },
    timeBudget(60_000),
  );
});
