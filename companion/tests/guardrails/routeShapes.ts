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
import { allRoutes, call, handlerSources, isRead, tree, type Route } from "./routeContractHarness.js";
import { candidates, concrete, fieldsOf, seedCase, type Ids } from "./routeContractSeed.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";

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
  /\[object Object\]|SyntaxError|TypeError|Cannot read propert|is not a function|is not iterable|ENAMETOOLONG|ERR_INVALID_ARG|SQLITE_|invalid store id/;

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

    async function ask(method: string, path: string, body: unknown): Promise<string | null> {
      const res = await call(server.base, { method, path, body });
      const json = String(res.headers["content-type"] ?? "").includes("json");
      const bad = res.status === 500 || (json && res.status >= 400 && RUNTIME_ERROR.test(res.body));
      return bad && !NOT_THE_BODY.test(res.body) ? `${res.status} ${res.body.slice(0, 160)}` : null;
    }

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
          // The body the route accepts: a wrong field in a refused body never gets past the first check.
          const path = concrete(route, caseId, ids);
          let base: Record<string, unknown> | undefined;
          for (const body of COSTLY.test(route.path) ? [] : candidates(route, sources, all, ids)) {
            const res = await call(server.base, { method: route.method, path, body });
            if (res.status < 300) {
              base = body;
              accepted++;
              break;
            }
          }
          base ??= candidates(route, sources, all, ids)[0] ?? {};
          const fields = [...new Set([...Object.keys(base), ...fieldsOf(sources.get(route.key) ?? "")])];
          const bodies: [string, unknown][] = [
            ["a body that is a list", [1]],
            ["no fields", {}],
          ];
          for (const field of fields)
            for (const [kind, value] of Object.entries(KINDS))
              bodies.push([`${field} = ${kind}`, { ...base, [field]: value }]);
          const queue = [...bodies];
          await Promise.all(
            Array.from({ length: 6 }, async () => {
              for (let next = queue.shift(); next; next = queue.shift()) {
                const [what, body] = next;
                const problem = await ask(route.method, path, body).catch(
                  (err: Error) => `no answer: ${err.message}`,
                );
                if (problem && !bad.has(route.key)) bad.set(route.key, `${what}: ${problem}`);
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
        expect(accepted).toBeGreaterThan(mine.length / 5);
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
