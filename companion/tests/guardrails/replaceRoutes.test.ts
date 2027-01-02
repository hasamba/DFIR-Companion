// GUARDRAIL: a route that replaces a saved document refuses a body it cannot read.
//
// A PUT that sanitizes whatever arrives turns a malformed request into an empty document, saves it
// over the analyst's work and answers OK. Every PUT route of the route inventory is sent bodies that
// carry nothing it can use: a list, no fields, an unknown field, and each field it reads as a number
// or a boolean. Each must be refused. replaceRoutesKnown.json lists the ones that answer 2xx today
// and the ones this walk cannot reach. Both only shrink.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { allRoutes, call, handlerSources } from "./routeContractHarness.js";
import { concrete, fieldsOf, seedCase, type Ids } from "./routeContractSeed.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";

const KNOWN = JSON.parse(readFileSync(join(import.meta.dirname, "replaceRoutesKnown.json"), "utf8")) as {
  acceptsAnUnreadableBody: string[];
  notReached: string[];
};

/** Collections that are listed at another path than their records live under. */
const LISTED_AT: Readonly<Record<string, string>> = { "/velociraptor/bundles": "/bundles" };

describe("every route that replaces a document", () => {
  let server: ContractServer;
  let ids: Ids;
  const caseId = "replace";
  const sources = handlerSources();
  const puts = allRoutes().filter((r) => r.method === "PUT");

  beforeAll(async () => {
    server = await startContractServer({
      noAiLimit: true,
      env: { DFIR_AI_AUTO_SYNTHESIZE_MS: "3600000" },
    });
    ids = await seedCase(server, caseId);
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  /** The path with a real id in it: the seeded one, or the first the collection above it lists. */
  async function target(path: string, seeded: string): Promise<string> {
    // The first parameter that is not the case's own: outside /cases, ":id" names the record.
    const own = path.startsWith("/cases/:id") ? "/cases/:id".length : 0;
    const found = path.slice(own).indexOf("/:");
    if (found < 0) return seeded;
    const at = own + found;
    const above = path.slice(0, at);
    const parent = (LISTED_AT[above] ?? above).replace("/cases/:id", `/cases/${caseId}`);
    const res = await call(server.base, { method: "GET", path: parent });
    const first = res.status === 200 ? /"id":\s*"([^"]+)"/.exec(res.body)?.[1] : undefined;
    if (!first) return seeded;
    const parts = seeded.split("/");
    parts[path.slice(0, at).split("/").length] = encodeURIComponent(first);
    return parts.join("/");
  }

  it(
    "refuses a body it cannot read",
    async () => {
      const accepts: string[] = [];
      const notReached: string[] = [];
      for (const route of puts) {
        const path = await target(route.path, concrete(route, caseId, ids));
        const fields = fieldsOf(sources.get(route.key) ?? "");
        const bodies: [string, unknown][] = [
          ["a list", [1]],
          ["no fields", {}],
          ["an unknown field", { zzz: 1 }],
          ["every field a number", Object.fromEntries(fields.map((f) => [f, 42]))],
          ["every field a boolean", Object.fromEntries(fields.map((f) => [f, true]))],
        ];
        const statuses: number[] = [];
        for (const [what, body] of bodies) {
          if (what.startsWith("every") && !fields.length) continue;
          const { status } = await call(server.base, { method: "PUT", path, body });
          statuses.push(status);
          if (status < 300) accepts.push(`${route.key}: ${what}`);
        }
        if (statuses.every((s) => s === 404 || s === 501 || s === 503)) notReached.push(route.key);
      }
      expect(accepts.filter((a) => !KNOWN.acceptsAnUnreadableBody.includes(a))).toEqual([]);
      expect(KNOWN.acceptsAnUnreadableBody.filter((a) => !accepts.includes(a))).toEqual([]);
      expect(notReached.sort()).toEqual([...KNOWN.notReached].sort());
      expect(puts.length).toBeGreaterThan(25);
    },
    timeBudget(60_000),
  );
});
