// GUARDRAIL: nothing graded Info reaches a model through a joined row. A detection and an Info record
// name one file and become one row; words only the Info record carried are in no field of that row, and
// in no request any AI button sends. The detection's own words are in the requests, so the row is read.
import { join } from "node:path";
import { AI_OFF_EXTRA_PATHS, AI_OFF_OWN_ANSWER } from "../../src/composition/aiCallRoutes.js";
import { AI_LIMIT_PATHS, AI_LIMIT_PATTERNS } from "../../src/composition/aiRateLimit.js";
import { describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startImportHarness } from "./importHarness.js";
import { IMPORT_SAMPLES } from "./importSamples.js";
import { allRoutes, call, handlerSources, idle, isCaseRoute } from "./routeContractHarness.js";
import { candidates, request, seedCase } from "./routeContractSeed.js";
import { startContractServer } from "./routeContractServer.js";
import { requestFieldNames } from "./routeInputHarness.js";

const SHOWN = "ESTAB";
const QUIET = "ZZQUIETSTATE";
const sample = IMPORT_SAMPLES.find((s) => s.kind === "velociraptor")!;
const record = JSON.parse(
  sample.render([{ host: "ACME-WS01", addr: "203.0.113.5", minute: 10 }]).trim(),
) as Record<string, unknown>;
// A connection in any state but ESTAB or LISTEN is graded Info.
const FILE =
  [record, { ...record, Status: QUIET }]
    .map((r) => JSON.stringify({ ...r, sha256: "ab".repeat(32) }))
    .join("\n") + "\n";

const isAiRoute = (rel: string): boolean =>
  AI_LIMIT_PATHS.has(rel) ||
  AI_LIMIT_PATTERNS.some((re) => re.test(rel.replace(/:\w+/g, "x"))) ||
  AI_OFF_EXTRA_PATHS.has(rel) ||
  AI_OFF_OWN_ANSWER.has(rel);

describe("an Info record joined to a detection", () => {
  it(
    "leaves its words in no field of the row",
    async () => {
      const harness = await startImportHarness();
      try {
        const { events } = await harness.parse(sample, FILE);
        expect(events).toHaveLength(1);
        expect(events[0].description).toContain("[also reported: and 1 Info record (Velociraptor)]");
        expect(JSON.stringify(events)).not.toContain(QUIET);
      } finally {
        await harness.stop();
      }
    },
    timeBudget(60_000),
  );

  it(
    "is in no request of any AI button",
    async () => {
      const server = await startContractServer();
      try {
        const ids = await seedCase(server, "quiet");
        await server.importText("quiet", sample, FILE);
        await call(server.base, {
          method: "POST",
          path: "/cases/quiet/ai-control",
          body: { enabled: true },
        });
        await idle(server, "quiet");
        const sources = handlerSources();
        const fields = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
        const buttons = allRoutes().filter(
          (r) => isCaseRoute(r) && r.method === "POST" && isAiRoute(r.path.slice("/cases/:id".length)),
        );
        for (const route of buttons)
          for (const body of candidates(route, sources, fields, ids)) {
            const from = server.asked().length;
            const res = await call(server.base, request(route, "quiet", ids, body));
            if (res.status === 202 || server.asked().length > from) await idle(server, "quiet");
            if (server.asked().length > from || res.status < 300) break;
          }
        const sent = server.asked().map((a) => a.body);
        expect(sent.filter((body) => body.includes(SHOWN)).length).toBeGreaterThan(3);
        expect(sent.filter((body) => body.includes(QUIET))).toEqual([]);
      } finally {
        await server.stop();
      }
    },
    timeBudget(180_000),
  );
});
