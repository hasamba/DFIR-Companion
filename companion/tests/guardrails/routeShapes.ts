// GUARDRAIL: EVERY writing route takes a field of the wrong shape, one field at a time, and what it
// stored still loads.
//
// routeInput.test.ts sends junk in every field of the case routes at once, which mostly tries each
// handler's first check. Here every write of the route inventory is asked, the global, settings and
// integration ones too: once with a body it accepts, then with one of its fields (read from the
// handler's source) replaced by each kind of wrong value. No answer may be a 500 or a raw runtime
// error. Then the server is started again on the same files and every read must still answer.
// The routes are shared out over test files by the first word of their path.
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { requestFieldNames } from "./routeInputHarness.js";
import {
  allRoutes,
  call,
  handlerSources,
  isRead,
  tree,
  type Reply,
  type Route,
} from "./routeContractHarness.js";
import { candidates, concrete, seedCase, type Ids } from "./routeContractSeed.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import { acceptedBody, askGroup, groupsOf, split } from "./routeShapesBodies.js";

/** One value of each unexpected kind a JSON body can carry. */
export const KINDS: Readonly<Record<string, unknown>> = {
  null: null,
  boolean: true,
  number: 42,
  array: [null, 7, {}],
  object: { nested: { x: 1 } },
  "empty string": "",
  "100 kB string": "A".repeat(100_000),
  "number as a string": "42",
  "far future": "9999-12-31T23:59:59Z",
  "NaN text": "NaN",
  "prototype keys": JSON.parse('{"__proto__":{"a":1},"constructor":{"prototype":{"b":2}}}'),
};

/** These end, lock or reconfigure what the other routes stand on, so they are asked after them. */
const LAST = /\/(delete|archive|restore|lock|unlock|password|status)$|^\/(settings|auth|admin)\b/;

const RUNTIME_ERROR =
  /\[object Object\]|SyntaxError|TypeError|Cannot read propert|is not a function|is not iterable|ENAMETOOLONG|ERR_INVALID_ARG|SQLITE_/;

/**
 * Answers that are not about what the client sent: the stand-in model's reply does not fit every
 * action, and the server may reach nothing outside this machine.
 */
const NOT_THE_BODY = /The AI reply could not be read|network is off in the guardrail server|transport error/;

/** An accepted body costs a key derivation here, on hundreds of requests: asked with a refused one. */
const COSTLY = /\/export\/encrypted$/;

const group = (r: Route): string =>
  r.path.replace(/^\/cases\/:id\//, "").split("/")[1 - Number(r.path.startsWith("/cases/:id/"))] ?? "";

export function routeShapes(part: number, parts: number): void {
  describe(`a field of the wrong shape, on every writing route, part ${part + 1} of ${parts}`, () => {
    let server: ContractServer;
    let ids: Ids;
    const caseId = "shapes";
    const sources = handlerSources();
    const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
    const writes = allRoutes().filter((r) => !isRead(r));
    const groups = [...new Set(writes.map(group))].sort();
    const mine = writes
      .filter((r) => groups.indexOf(group(r)) % parts === part)
      .sort((a, b) => Number(LAST.test(a.path)) - Number(LAST.test(b.path)));

    let before: string[] = [];

    beforeAll(async () => {
      server = await startContractServer({
        noAiLimit: true,
        env: { DFIR_AI_AUTO_SYNTHESIZE_MS: "3600000", DFIR_AI_WATSON_REACT_DELAY_SEC: "3600" },
      });
      ids = await seedCase(server, caseId);
      before = await reads();
    }, timeBudget(60_000));
    afterAll(() => server?.stop());

    const problemOf = (res: Reply): string | null => {
      const json = String(res.headers["content-type"] ?? "").includes("json");
      const bad = res.status === 500 || (json && res.status >= 400 && RUNTIME_ERROR.test(res.body));
      return bad && !NOT_THE_BODY.test(res.body) ? `${res.status} ${res.body.slice(0, 160)}` : null;
    };

    /** Every read that answers badly, or hands back "[object Object]" as a value. */
    async function reads(): Promise<string[]> {
      const bad: string[] = [];
      for (const route of allRoutes().filter(isRead)) {
        if (/\/(stream|events)$/.test(route.path)) continue;
        const res = await call(server.base, { method: "GET", path: concrete(route, caseId, ids) });
        const json = String(res.headers["content-type"] ?? "").includes("json");
        if (res.status === 500) bad.push(`GET ${route.path}: 500`);
        else if (json && res.body.includes("[object Object]")) bad.push(`GET ${route.path}: [object Object]`);
      }
      return bad;
    }

    it(
      "answers every one without a 500 or a runtime error",
      async () => {
        const bad = new Map<string, string>();
        let accepted = 0;
        for (const route of mine) {
          const at = { base: server.base, route, path: concrete(route, caseId, ids) };
          const found = COSTLY.test(route.path)
            ? { body: candidates(route, sources, all, ids)[0] ?? {}, accepted: false }
            : await acceptedBody(at, sources, all, ids, caseId, (res) => NOT_THE_BODY.test(res.body));
          const base = found.body;
          if (found.accepted) accepted++;
          const { single, grouped } = split(base, sources.get(route.key) ?? "");
          const send = (what: string, body: unknown) => async () => {
            const res = await call(at.base, { method: route.method, path: at.path, body });
            const problem = problemOf(res);
            return problem && `${what}: ${problem}`;
          };
          const queue = [send("a body that is a list", [1]), send("no fields", {})];
          for (const [kind, value] of Object.entries(KINDS)) {
            for (const field of single) queue.push(send(`${field} = ${kind}`, { ...base, [field]: value }));
            for (const names of groupsOf(grouped, value))
              queue.push(async () => {
                const problem = await askGroup(at, base, names, value, problemOf);
                return problem && `${kind} in ${problem}`;
              });
          }
          await Promise.all(
            Array.from({ length: 6 }, async () => {
              for (let next = queue.shift(); next; next = queue.shift()) {
                const problem = await next().catch((err: Error) => `no answer: ${err.message}`);
                if (problem && !bad.has(route.key)) bad.set(route.key, problem);
              }
            }),
          );
        }
        expect([...bad].map(([route, why]) => `${route} with ${why}`).sort()).toEqual([]);
        // String(x) of an object, saved: no later read need show it for the case to hold it.
        const saved = [...tree(server.casesRoot).keys()].filter(
          (f) => !/\.(log|sqlite|sqlite-wal|sqlite-shm)$|(^|\/)logs\//.test(f),
        );
        const holding = saved.filter(
          (f) =>
            statSync(join(server.casesRoot, f)).isFile() &&
            (/object.Object/.test(f) ||
              readFileSync(join(server.casesRoot, f), "utf8").includes("[object Object]")),
        );
        expect(holding.map((f) => f.replace(/[0-9a-f-]{36}/g, "<id>")).sort()).toEqual([]);
        expect(mine.length).toBeGreaterThan(writes.length / parts / 3);
        // A floor: if the bodies stop being accepted, the wrong shapes only try each first check.
        expect(accepted).toBeGreaterThan(mine.length / 4);
      },
      timeBudget(300_000),
    );

    it(
      "stored nothing that fails to load when the server starts again",
      async () => {
        await server.restart();
        expect((await reads()).filter((r) => !before.includes(r))).toEqual([]);
      },
      timeBudget(90_000),
    );
  });
}
