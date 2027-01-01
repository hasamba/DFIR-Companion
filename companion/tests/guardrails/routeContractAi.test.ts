// GUARDRAIL: a case with AI switched off sends nothing to a model, and every route that does call a
// model is under the per-case rate limit.
//
// Which routes call a model is learnt by effect: each POST is pressed with AI on against a stand-in
// model that counts requests, so a new AI button is found whatever it is named or wherever it is
// mounted. aiRouteCoverage.test.ts and aiOffGate.test.ts scan the route source for known gate words.
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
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
 * Writes that refuse every body here, with the status of the last refusal: an integration that is not
 * set up (501), an item the case does not hold (404, 409, 410), or a body too particular to guess
 * (400, 415). Whether they call a model is not judged. The list must match exactly, so a new route is
 * judged the day it lands or shows up in a diff here. Regenerate: UPDATE_ROUTE_UNJUDGED=1.
 */
const UNJUDGED = new URL("./route-contract-unjudged.json", import.meta.url);

describe("the AI switch and the AI rate limit", () => {
  let server: ContractServer;
  const sources = handlerSources();
  const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
  const routes = allRoutes().filter((r) => !isRead(r) && !ENDS_THE_CASE.test(r.path));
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
      for (const route of routes) {
        let done = false;
        let status = 0;
        for (const body of bodies(route, on.caseId, on.ids)) {
          let out = await press(ask(route, on.caseId, on.ids, body), on.caseId);
          if (out.res.status === 429 && isCaseRoute(route)) {
            on = await freshCase(true); // this case's AI budget is spent
            out = await press(ask(route, on.caseId, on.ids, body), on.caseId);
          }
          status = out.res.status;
          if (status === 0) break; // no answer within the limit: another body would wait as long
          if (out.called) modelRoutes.push(route);
          if (out.called || succeeded(out.res)) {
            accepted.set(route.key, body);
            done = true;
            break;
          }
        }
        if (!done && route.method !== "DELETE") refused[route.key] = status;
      }
      if (process.env.UPDATE_ROUTE_UNJUDGED) writeFileSync(UNJUDGED, `${JSON.stringify(refused, null, 2)}\n`);
      const listed = JSON.parse(readFileSync(UNJUDGED, "utf8")) as Record<string, number>;
      const notListed = Object.keys(refused).filter((k) => !(k in listed));
      expect(notListed, "give these a body in HINTS (routeContractSeed.ts), or list them").toEqual([]);
      expect(
        Object.keys(listed).filter((k) => !(k in refused)),
        "judged now: remove from the list",
      ).toEqual([]);
      expect(accepted.size).toBeGreaterThan(150);
      expect(modelRoutes.length).toBeGreaterThan(18);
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
      expect(judged).toBeGreaterThan(300);
    },
    timeBudget(90_000),
  );

  it(
    "answers 429 with Retry-After on every model route once the case's AI budget is spent",
    async () => {
      const flood = await freshCase(true);
      const translate = routes.find((r) => r.key === "POST /cases/:id/translate-query")!;
      let spent = 0;
      for (let i = 0; i < 30; i++) {
        const out = await press(
          ask(translate, flood.caseId, flood.ids, accepted.get(translate.key)!),
          flood.caseId,
        );
        if (out.res.status === 429) break;
        spent += out.called ? 1 : 0;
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
      expect([...new Set(unlimited)].sort()).toEqual(Object.keys(NOT_LIMITED).sort());
      expect(judged).toBeGreaterThan(18);
    },
    timeBudget(90_000),
  );
});
