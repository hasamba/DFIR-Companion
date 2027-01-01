// GUARDRAIL: a GET changes no case, whether it is open, closed or archived.
//
// The real server, and the case folder hashed around every read, so a derived cache or a repair
// saved on the way out fails here. closedCaseReadsDoNotWrite.test.ts covers a few named reads.
// The states are split over two test files to keep each short.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { call, changes, idle, isRead, succeeded } from "./routeContractHarness.js";
import { ALLOWED_WRITES, frozenCases } from "./routeContractStates.js";

export function readsWalk(states: readonly ("open" | "closed" | "archived")[]): void {
  describe(`reads of ${states.join(" and ")} cases`, () => {
    const frozen = frozenCases();
    const used = new Set<string>();
    beforeAll(() => frozen.start(states), frozen.timeout);
    afterAll(() => frozen.stop());

    for (const caseId of states) {
      it(
        `no GET changes a ${caseId} case`,
        async () => {
          const bad: string[] = [];
          let judged = 0;
          let before = await frozen.settled(caseId);
          for (const route of frozen.routes.filter(isRead)) {
            const [first, , third] = frozen.asking(route, caseId);
            let answered = false;
            // Without and with the query fields its handler reads.
            for (const c of new Set([third ?? first, first]))
              answered = succeeded(await call(frozen.server().base, c)) || answered;
            if (answered && frozen.aboutACase(route)) judged++;
            const after = changes(before, frozen.folder(caseId)).length
              ? await frozen.settled(caseId)
              : frozen.folder(caseId);
            if (ALLOWED_WRITES[route.key] && changes(before, after).length) used.add(route.key);
            const made = frozen.unexplained(route.key, changes(before, after));
            if (made.length) bad.push(`${route.key} changed ${made.join(", ")}`);
            before = after;
          }
          await idle(frozen.server(), caseId);
          expect(changes(before, await frozen.settled(caseId))).toEqual([]);
          expect(bad).toEqual([]);
          expect(judged).toBeGreaterThan(100);
        },
        frozen.timeout,
      );
    }

    it("uses every write allowance", () => {
      expect([...used].sort()).toEqual(
        Object.keys(ALLOWED_WRITES)
          .filter((k) => k.startsWith("GET "))
          .sort(),
      );
    });
  });
}
