// GUARDRAIL: a case id that names nothing, or is not a case id, gets a refusal and leaves no file.
//
// Each route answers this through a gate or its own check, and a route outside /cases/:id/ has only
// its own. This walks the whole recorded route table on the real server, and judges by what was
// written. caseWriteExistsGate.test.ts and caseReadExistsGate.test.ts cover only /cases/:id/, and
// judge a skeleton app by its status.
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { requestFieldNames } from "./routeInputHarness.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  allRoutes,
  call,
  changes,
  handlerSources,
  isCaseRoute,
  isRead,
  succeeded,
  tree,
  type Call,
  type Route,
} from "./routeContractHarness.js";
import { candidates, caseIdFields, namesACase, request } from "./routeContractSeed.js";

const UNKNOWN = "nobody-here";
const ids = {};

/** Routes whose job is to make a case: a new id is what they are for. */
const CREATES = new Set([
  "POST /cases",
  "POST /cases/seed-demo",
  "POST /cases/import/encrypted",
  "POST /cases/import/zip",
]);

/**
 * Writes that answer 2xx for a case that was never made. Each still writes nothing. Reads are not
 * judged by status: answering empty for a case not yet made is the documented behaviour
 * (composition/caseWriteExistsGate.ts). They are judged by what they write.
 */
const UNKNOWN_2XX: Readonly<Record<string, string>> = {
  "POST /cases/:id/lock": "only clears this browser's unlock cookie; must work after the case is gone",
  "POST /diagnostics/support-bundle": "the bundle is of the server; an unseen case adds no log to it",
  "POST /velociraptor/reconnect": 'a connection report; says ok:false, "case has no server set"',
};

/** Segments that must never be taken for a case id. `climb` names the folder a traversal would make. */
const BAD_IDS = [
  "%2e%2e",
  "..%2f..%2fclimb",
  "..%5c..%5cclimb",
  "%2e%2e%2f%2e%2e%2fclimb",
  ".hidden",
  "a..b",
  "-dash",
  "a%20b",
  "a%00b",
  "x".repeat(81),
];
const BAD_VALUES = ["../../climb", "..\\..\\climb", "/tmp/climb", "x".repeat(81)];

describe("case ids that name nothing", () => {
  let server: ContractServer;
  const sources = handlerSources();
  const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
  const routes = allRoutes();
  const idFields = caseIdFields(all);
  /** The cases root without the server's own files, which sit at its top as dot files. */
  const casesTree = () => tree(server.casesRoot, /^\./);
  // The top of the throwaway folder, without the server's own logs and timed metrics.
  const everything = () =>
    tree(join(server.casesRoot, "..", "..", "..", ".."), /(^|\/)(logs|diagnostics)(\/|$)|^home(\/|$)/);
  const takesCaseId = (r: Route): boolean => isCaseRoute(r) || namesACase(sources.get(r.key) ?? "");
  const named = (value: string) => Object.fromEntries(idFields.map((f) => [f, value]));

  beforeAll(async () => {
    server = await startContractServer({ nest: 3 });
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  /** The requests that ask a route about `caseId`: by path, or by body and query. */
  function asking(route: Route, caseId: string): Call[] {
    if (isCaseRoute(route))
      return candidates(route, sources, all, ids).map((b) => request(route, caseId, ids, b));
    const query = `?${idFields.map((f) => `${f}=${encodeURIComponent(caseId)}`).join("&")}`;
    return candidates(route, sources, all, ids, named(caseId)).map((b) => {
      const c = request(route, "p1", ids, b);
      return route.method === "GET" ? c : { ...c, path: c.path + query };
    });
  }

  it(
    "leaves no folder for an unknown case, and answers no 2xx or 500",
    async () => {
      const bad: string[] = [];
      const answered = new Set<string>();
      let judged = 0;
      let before = casesTree();
      for (const route of routes.filter((r) => !CREATES.has(r.key))) {
        const aboutACase = takesCaseId(route);
        if (aboutACase) judged++;
        for (const c of asking(route, UNKNOWN)) {
          const res = await call(server.base, c);
          if (aboutACase && res.status === 500) bad.push(`${route.key} → 500 ${res.body.slice(0, 160)}`);
          if (aboutACase && !isRead(route) && succeeded(res)) answered.add(route.key);
        }
        const after = casesTree();
        const made = changes(before, after);
        if (made.length) bad.push(`${route.key} wrote ${made.join(", ")}`);
        before = after;
      }
      expect([...new Set(bad)]).toEqual([]);
      expect([...answered].sort()).toEqual(Object.keys(UNKNOWN_2XX).sort());
      expect(judged).toBeGreaterThan(480);
    },
    timeBudget(60_000),
  );

  it(
    "refuses a malformed id in the path with a 4xx",
    async () => {
      const bad: string[] = [];
      let judged = 0;
      const before = everything();
      for (const route of routes.filter(isCaseRoute)) {
        judged++;
        for (const id of BAD_IDS) {
          const res = await call(server.base, request(route, id, ids, {}));
          if (res.status < 400 || res.status >= 500)
            bad.push(`${route.key} with ${id.slice(0, 30)} → ${res.status}`);
        }
      }
      expect(bad).toEqual([]);
      expect(changes(before, everything())).toEqual([]);
      expect(judged).toBeGreaterThan(480);
    },
    timeBudget(60_000),
  );

  it(
    "refuses a malformed id in the body or query with a 4xx",
    async () => {
      const bad: string[] = [];
      const judged = new Set<string>();
      let before = everything();
      for (const route of routes.filter((r) => !isCaseRoute(r))) {
        const aboutACase = takesCaseId(route);
        for (const value of BAD_VALUES) {
          for (const c of asking(route, value)) {
            const res = await call(server.base, c);
            if (!aboutACase) continue;
            if (res.status === 500) bad.push(`${route.key} → 500 for ${value.slice(0, 20)}`);
            judged.add(route.key);
            if (succeeded(res)) bad.push(`${route.key} → ${res.status} for ${value.slice(0, 20)}`);
          }
        }
        const after = everything();
        // A route that takes no case writes the server's own stores, as it should; not into a case.
        const made = changes(before, after).filter((p) => aboutACase || /(^|\/)cases\/[^.]|climb/.test(p));
        if (made.length) bad.push(`${route.key} wrote ${made.join(", ")}`);
        before = after;
      }
      expect([...new Set(bad)]).toEqual([]);
      expect(judged.size).toBeGreaterThan(8);
    },
    timeBudget(60_000),
  );
});
