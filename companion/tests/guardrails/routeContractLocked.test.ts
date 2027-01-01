// GUARDRAIL: a password-locked case gives nothing out and takes nothing in without its unlock.
//
// caseLockGate covers /cases/:id/ by prefix; a route that names its case in the body or query, or
// reads every case, has to keep the lock itself. This presses the whole route table on the real
// server against a locked case, and looks at the answer and at the case folder. bodyCaseLock,
// jobsCaseLock and capturesLockGate.test.ts cover named routes.
import { randomUUID } from "node:crypto";
import { join } from "node:path";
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
  quiet,
  succeeded,
  type Route,
} from "./routeContractHarness.js";
import {
  MARKER,
  candidates,
  caseIdFields,
  namesACase,
  request,
  seedCase,
  type Ids,
} from "./routeContractSeed.js";

const LOCKED = "locked";
const PASSWORD = `locked-${randomUUID()}`;

/** Case routes that answer a caller who has not unlocked. */
const OPEN_TO_ANYONE: Readonly<Record<string, string>> = {
  "GET /cases/:id/lock-status": "how a client learns the case is locked",
  "POST /cases/:id/unlock": "where the password is given",
  "POST /cases/:id/lock": "forgets this browser's unlock",
  "POST /cases/:id/push": "demands its own push key, and refuses with 403 without one",
};
/** Not pressed on the locked case: each removes the lock or the case by design, for its holder. */
const NOT_PRESSED: Readonly<Record<string, string>> = {
  "POST /cases/seed-demo": "asked about this case by name; it refuses a locked one (bodyCaseLock.test.ts)",
};

/** Routes outside /cases/:id/ that answer 2xx when told to act on the locked case. */
const ANSWERS_ABOUT_IT: Readonly<Record<string, string>> = {
  "POST /diagnostics/support-bundle": "the server's bundle; it leaves a locked case's log out",
};

describe("a password-locked case", () => {
  let server: ContractServer;
  let ids: Ids;
  const sources = handlerSources();
  const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
  const routes = allRoutes().filter((r) => !NOT_PRESSED[r.key]);
  const folder = () => quiet(join(server.casesRoot, LOCKED), 40);
  const named = () => Object.fromEntries(caseIdFields(all).map((f) => [f, LOCKED]));

  beforeAll(async () => {
    server = await startContractServer();
    ids = await seedCase(server, LOCKED);
    const res = await call(server.base, {
      method: "POST",
      path: `/cases/${LOCKED}/password`,
      body: { newPassword: PASSWORD },
    });
    if (!succeeded(res)) throw new Error(`password: ${res.status} ${res.body}`);
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  function asking(route: Route) {
    if (isCaseRoute(route))
      return candidates(route, sources, all, ids).map((b) => request(route, LOCKED, ids, b));
    const query = `?${caseIdFields(all)
      .map((f) => `${f}=${LOCKED}`)
      .join("&")}`;
    return candidates(route, sources, all, ids, named()).map((b) => {
      const c = request(route, LOCKED, ids, b);
      return isRead(route) ? c : { ...c, path: c.path + query };
    });
  }

  it(
    "refuses every case route",
    async () => {
      const answered = new Set<string>();
      const shown: string[] = [];
      const wrote: string[] = [];
      let judged = 0;
      let before = await folder();
      for (const route of routes.filter(isCaseRoute)) {
        judged++;
        for (const c of asking(route)) {
          const res = await call(server.base, c);
          if (res.status !== 401) answered.add(route.key);
          if (res.body.includes(MARKER)) shown.push(route.key);
        }
        if (!answered.has(route.key)) continue;
        const after = await folder();
        const made = changes(before, after);
        if (made.length) wrote.push(`${route.key} changed ${made.join(", ")}`);
        before = after;
      }
      expect([...new Set(shown)]).toEqual([]);
      expect(wrote).toEqual([]);
      expect([...answered].sort()).toEqual(Object.keys(OPEN_TO_ANYONE).sort());
      expect(changes(before, await folder())).toEqual([]);
      expect(judged).toBeGreaterThan(480);
    },
    timeBudget(60_000),
  );

  it(
    "is not shown or changed by a route that takes no case in its path",
    async () => {
      const shown: string[] = [];
      const wrote: string[] = [];
      const answered: string[] = [];
      let judged = 0;
      let about = 0;
      let before = await folder();
      for (const route of routes.filter((r) => !isCaseRoute(r))) {
        judged++;
        const takesCase = namesACase(sources.get(route.key) ?? "");
        if (takesCase) about++;
        for (const c of asking(route)) {
          const res = await call(server.base, c);
          if (res.body.includes(MARKER)) shown.push(route.key);
          if (takesCase && succeeded(res)) answered.push(route.key);
        }
        const after = await folder();
        const made = changes(before, after);
        if (made.length) wrote.push(`${route.key} changed ${made.join(", ")}`);
        before = after;
      }
      expect([...new Set(shown)]).toEqual([]);
      expect(wrote).toEqual([]);
      expect([...new Set(answered)].sort()).toEqual(Object.keys(ANSWERS_ABOUT_IT).sort());
      expect(judged).toBeGreaterThan(400);
      expect(about).toBeGreaterThan(8);
    },
    timeBudget(60_000),
  );
});
