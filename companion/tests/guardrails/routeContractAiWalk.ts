// GUARDRAIL: a case with AI switched off sends nothing to a model, and every route that does call a
// model is under the per-case rate limit.
//
// Which routes call a model is learnt by effect: each POST is pressed with AI on against a stand-in
// model that counts requests, so a new AI button is found whatever it is named or wherever it is
// mounted. aiRouteCoverage.test.ts and aiOffGate.test.ts scan the route source for known gate words.
// The routes are split over two test files, shared out by the first word of their path, to keep each short.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { aiOffGateApplies } from "../../src/composition/aiCallRoutes.js";
import { timeBudget } from "../helpers/poll.js";
import { requestFieldNames } from "./routeInputHarness.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  allRoutes,
  call,
  handlerSources,
  idle,
  isCaseRoute,
  isRead,
  succeeded,
  type Call,
  type Route,
} from "./routeContractHarness.js";
import { candidates, caseIdFields, namesACase, request, seedCase, type Ids } from "./routeContractSeed.js";

/** Ends, hides or locks the case the walk stands on. */
const ENDS_THE_CASE = /^\/cases\/:id\/(delete|archive|restore|lock|unlock|password|status|ai-control)$/;

/** Routes that call a model for a case whose AI is off. */
const CALLS_WHILE_OFF: Readonly<Record<string, string>> = {};
/** Model-calling routes that a spent per-case AI budget does not stop. */
const NOT_LIMITED: Readonly<Record<string, string>> = {
  "POST /diagnostics/ai-test": "an administrator's connection test; names no case, so has no case budget",
  "POST /diagnostics/preflight": "the administrator's setup check; names no case",
};
/**
 * Routes the server itself meters or switches off as AI, that did not reach the model here. What the
 * three invariants say about them is not proven. The list must match exactly.
 */
const NO_MODEL_CALL_HERE: Readonly<Record<string, string>> = {
  "POST /cases/:id/mcp/agent": "runs a command-line agent, not the model endpoint; none is installed",
  "POST /cases/:id/mcp/agent-upload": "the same agent, over an upload",
  "POST /cases/:id/memory/next-steps": "the seeded case holds no memory-forensics results",
  "POST /cases/:id/timeline-gaps/hypothesize": "the seeded timeline has no gap to explain",
};
/**
 * Writes that refuse every body here, with the status of the last refusal: an integration that is not
 * set up (501), an item the case does not hold (404, 409, 410), or a body too particular to guess
 * (400, 415). Whether they call a model is not judged. The list must match exactly, so a new route is
 * judged the day it lands or shows up in a diff here. Regenerate: UPDATE_ROUTE_UNJUDGED=1.
 */
const UNJUDGED = new URL("./route-contract-unjudged.json", import.meta.url);

export function aiContract(half: 0 | 1): void {
  describe(`the AI switch and the AI rate limit, half ${half + 1} of 2`, () => {
    let server: ContractServer;
    const sources = handlerSources();
    const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
    const writes = allRoutes().filter((r) => !isRead(r) && !ENDS_THE_CASE.test(r.path));
    // Routes under one word go to the same half: one often needs what another made (undo, then redo).
    const group = (r: Route) => r.path.replace(/^\/cases\/:id\//, "").split("/")[0];
    const groups = [...new Set(writes.map(group))];
    const routes = writes.filter((r) => groups.indexOf(group(r)) % 2 === half);
    /** The request that got a route to answer, or to call a model, with AI on. */
    const accepted = new Map<string, Record<string, unknown>>();
    const modelRoutes: Route[] = [];
    let seeded = 0;

    beforeAll(async () => {
      server = await startContractServer({
        // No run of its own accord: a model call must belong to the request that was just made.
        env: { DFIR_AI_AUTO_SYNTHESIZE_MS: "3600000", DFIR_AI_WATSON_REACT_DELAY_SEC: "3600" },
      });
    }, timeBudget(60_000));
    afterAll(() => server?.stop());

    async function freshCase(ai: boolean): Promise<{ caseId: string; ids: Ids }> {
      const caseId = `case-${++seeded}`;
      const ids = await seedCase(server, caseId);
      if (ai)
        await call(server.base, {
          method: "POST",
          path: `/cases/${caseId}/ai-control`,
          body: { enabled: true },
        });
      await idle(server, caseId);
      return { caseId, ids };
    }

    const aboutACase = (r: Route) => isCaseRoute(r) || namesACase(sources.get(r.key) ?? "");

    function ask(route: Route, caseId: string, ids: Ids, body: Record<string, unknown>): Call {
      const c = request(route, caseId, ids, body);
      if (isCaseRoute(route) || !aboutACase(route)) return c;
      return {
        ...c,
        path: `${c.path}?${caseIdFields(all)
          .map((f) => `${f}=${caseId}`)
          .join("&")}`,
      };
    }
    const bodies = (route: Route, caseId: string, ids: Ids) =>
      candidates(route, sources, all, ids, Object.fromEntries(caseIdFields(all).map((f) => [f, caseId]))).map(
        (b) =>
          isCaseRoute(route)
            ? Object.fromEntries(Object.entries(b).filter(([k]) => !/case_?ids?$/i.test(k)))
            : b,
      );

    /** Send, wait for the work it started, and count what reached the model. */
    async function press(c: Call, caseId: string) {
      const before = server.modelCalls();
      const res = await call(server.base, c);
      if (res.status === 202 || server.modelCalls() > before) await idle(server, caseId);
      return { res, called: server.modelCalls() - before };
    }

    it(
      "finds the routes that call a model, with AI on",
      async () => {
        let on = await freshCase(true);
        const refused: Record<string, number> = {};
        /** Try every body; answers the last status when none was accepted and no model was called. */
        async function discover(route: Route): Promise<number | null> {
          let status = 0;
          for (const body of bodies(route, on.caseId, on.ids)) {
            let out = await press(ask(route, on.caseId, on.ids, body), on.caseId);
            if (out.res.status === 429 && isCaseRoute(route)) {
              on = await freshCase(true); // this case's AI budget is spent
              out = await press(ask(route, on.caseId, on.ids, body), on.caseId);
            }
            status = out.res.status;
            if (out.called) modelRoutes.push(route);
            if (out.called || succeeded(out.res)) {
              accepted.set(route.key, body);
              return null;
            }
            if (status === 0) break; // no answer within the limit: another body would wait as long
          }
          return status;
        }
        const listed = JSON.parse(readFileSync(UNJUDGED, "utf8")) as Record<string, number>;
        for (const route of routes) {
          let status = await discover(route);
          // Earlier presses change the case; a route nobody listed gets a clean one before it counts.
          if (status !== null && route.method !== "DELETE" && !(route.key in listed)) {
            on = await freshCase(true);
            status = await discover(route);
          }
          if (status !== null && route.method !== "DELETE") refused[route.key] = status;
        }
        const mine = new Set(routes.map((r) => r.key));
        if (process.env.UPDATE_ROUTE_UNJUDGED) {
          const others = Object.entries(listed).filter(
            ([k]) => !mine.has(k) && writes.some((r) => r.key === k),
          );
          const next = Object.fromEntries(
            [...others, ...Object.entries(refused)].sort(([a], [b]) => (a < b ? -1 : 1)),
          );
          writeFileSync(UNJUDGED, `${JSON.stringify(next, null, 2)}\n`);
          return;
        }
        const notListed = Object.keys(refused).filter((k) => !(k in listed));
        expect(notListed, "give these a body in HINTS (routeContractSeed.ts), or list them").toEqual([]);
        const stale = Object.keys(listed).filter(
          (k) => (mine.has(k) && !(k in refused)) || !writes.some((r) => r.key === k),
        );
        expect(stale, "judged now, or gone: remove from the list").toEqual([]);
        const claimed = routes.filter(
          (r) =>
            isCaseRoute(r) && aiOffGateApplies(r.method, r.path.slice("/cases/:id".length), { ai: true }),
        );
        const silent = claimed.filter((r) => !modelRoutes.includes(r)).map((r) => r.key);
        expect(silent.sort()).toEqual(
          Object.keys(NO_MODEL_CALL_HERE)
            .filter((k) => mine.has(k))
            .sort(),
        );
        expect(accepted.size).toBeGreaterThan(60);
        expect(modelRoutes.length).toBeGreaterThan(7);
      },
      timeBudget(90_000),
    );

    it(
      "sends nothing to a model for a case with AI off",
      async () => {
        const off = await freshCase(false);
        const called: string[] = [];
        let judged = 0;
        // The routes that call a model first, with the body that reached it, then every other one.
        const order = [...modelRoutes, ...routes.filter((r) => !modelRoutes.includes(r) && aboutACase(r))];
        for (const route of order.filter(aboutACase)) {
          judged++;
          const known = accepted.get(route.key);
          const own = bodies(route, off.caseId, off.ids);
          // The accepted body, with this case's ids in place of the other one's.
          const list = known
            ? [own.find((b) => Object.keys(b).join() === Object.keys(known).join()) ?? known]
            : own;
          for (const body of list) {
            const out = await press(ask(route, off.caseId, off.ids, body), off.caseId);
            if (out.called) called.push(route.key);
          }
        }
        expect([...new Set(called)].sort()).toEqual(Object.keys(CALLS_WHILE_OFF).sort());
        expect(judged).toBeGreaterThan(115);
      },
      timeBudget(90_000),
    );

    it(
      "answers 429 with Retry-After on every model route once the case's AI budget is spent",
      async () => {
        const flood = await freshCase(true);
        const translate = writes.find((r) => r.key === "POST /cases/:id/translate-query")!;
        let spent = 0;
        for (const body of bodies(translate, flood.caseId, flood.ids)) {
          for (let i = 0; i < 30; i++) {
            const out = await press(ask(translate, flood.caseId, flood.ids, body), flood.caseId);
            spent += out.called ? 1 : 0;
            if (!out.called) break;
          }
        }
        expect(spent).toBeGreaterThan(5);

        const unlimited: string[] = [];
        let judged = 0;
        for (const route of modelRoutes) {
          judged++;
          const body = bodies(route, flood.caseId, flood.ids)[0];
          const send = () =>
            press(ask(route, flood.caseId, flood.ids, accepted.get(route.key) ?? body), flood.caseId);
          let out = await send();
          // A route with no case in its path has no budget to share: flood it on its own.
          for (let i = 0; !isCaseRoute(route) && out.res.status !== 429 && i < 30; i++) out = await send();
          const retry = Number(out.res.headers["retry-after"]);
          if (out.res.status !== 429 || !(retry >= 1)) unlimited.push(route.key);
        }
        const expected = Object.keys(NOT_LIMITED).filter((k) => routes.some((r) => r.key === k));
        expect([...new Set(unlimited)].sort()).toEqual(expected.sort());
        expect(judged).toBeGreaterThan(7);
      },
      timeBudget(90_000),
    );
  });
}
