// GUARDRAIL: no case route answers a wrong-typed request with a 500, a raw runtime error, or by
// saving "[object Object]".
//
// A handler that does `String(req.body.ref)` or passes a field straight to a store compiles, lints and
// passes its own tests; it breaks on the first client that sends a list. Those bugs were fixed one
// route at a time (#3794, #3850, #3868, #3892, #3907). This walks the recorded route table, which
// routeInventory.test.ts keeps equal to the live router, and sends each route
// every field name the handlers read, with a value of the wrong type, so a new route or a new field
// is covered the day it lands.
//
// Only what a client did wrong is judged. A 501, 502 or 503 is the server saying it is not set up.
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { JUNK, caseRoutes, junkBody, requestFieldNames, type CaseRoute } from "./routeInputHarness.js";

/** Each ends or hides the case, so the requests after it would test nothing. */
const ENDS_THE_CASE = /^\/cases\/:id\/(delete|archive|restore|lock|unlock|password|status)$/;
/** Needs the AI provider, which is unreachable here; its 500 is the provider's failure. */
const PROVIDER_DOWN = /transport error/;
const RUNTIME_ERROR =
  /\[object Object\]|SyntaxError|TypeError|Cannot read propert|is not a function|is not iterable|ENOENT|ENAMETOOLONG|ERR_INVALID_ARG|SQLITE_|invalid store id/;
const PARALLEL = 4;
const REQUEST_MS = timeBudget(10_000);

describe("every case route survives wrong-typed input", () => {
  let server: GuardServer;
  const routes: CaseRoute[] = caseRoutes().filter((r) => !ENDS_THE_CASE.test(r.path));
  const fields = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));

  beforeAll(async () => {
    server = await startGuardServer();
  }, timeBudget(60_000));

  afterAll(() => server?.stop());

  async function send(route: CaseRoute, caseId: string, value: unknown): Promise<string | null> {
    const path = route.path.replace(":id", caseId).replace(/:[A-Za-z]+(\([^)]*\))?/g, "p1");
    const text = typeof value === "object" ? "[]" : String(value).slice(0, 40);
    const query = fields.slice(0, 80).map((f) => `${f}=${encodeURIComponent(text)}`);
    const reading = route.method === "get";
    const res = await fetch(server.base + path + (reading ? `?${query.join("&")}` : ""), {
      method: route.method.toUpperCase(),
      signal: AbortSignal.timeout(REQUEST_MS),
      ...(reading
        ? {}
        : {
            headers: { "content-type": "application/json" },
            body: JSON.stringify(junkBody(fields, value)),
          }),
    });
    const body = await res.text();
    if (PROVIDER_DOWN.test(body)) return null;
    // A page carries its own scripts, which may name these errors; an answer to an API call may not.
    const json = res.headers.get("content-type")?.includes("json") === true;
    const bad = res.status === 500 || (json && RUNTIME_ERROR.test(body));
    return bad ? `${route.method.toUpperCase()} ${route.path} → ${res.status} ${body.slice(0, 200)}` : null;
  }

  it("found the routes and the fields", () => {
    expect(routes.length).toBeGreaterThan(450);
    expect(fields.length).toBeGreaterThan(250);
  });

  it.each(Object.entries(JUNK))(
    "with a %s in every field",
    async (label, value) => {
      const caseId = `guard-${label.replace(/\W/g, "-")}`;
      await server.createCase(caseId);
      const queue = [...routes];
      const unanswered: CaseRoute[] = [];
      const bad: string[] = [];
      // fetch reports a dropped connection as the TypeError "fetch failed".
      const noAnswer = (err: unknown): boolean =>
        err instanceof Error && (err.name === "TimeoutError" || err.message === "fetch failed");
      const worker = async (): Promise<void> => {
        for (let route = queue.shift(); route; route = queue.shift()) {
          try {
            const problem = await send(route, caseId, value);
            if (problem) bad.push(problem);
          } catch (err) {
            if (!noAnswer(err)) throw err;
            unanswered.push(route);
          }
        }
      };
      await Promise.all(Array.from({ length: PARALLEL }, worker));
      // A busy machine answers late, and Windows can reset a kept-open connection the server just closed.
      // Only a request that gets no answer again, with the server idle, is a defect (a crash included).
      for (const route of unanswered) {
        const problem = await send(route, caseId, value).catch((err: unknown) => {
          if (!noAnswer(err)) throw err;
          return `${route.method.toUpperCase()} ${route.path} → never answered`;
        });
        if (problem) bad.push(problem);
      }
      expect(bad.sort()).toEqual([]);
    },
    timeBudget(90_000),
  );
});
