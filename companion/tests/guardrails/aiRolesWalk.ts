// GUARDRAIL: every AI button uses the text role for text, works on an install with no vision model,
// and refuses in one shape.
//
// The buttons are the routes the server meters or switches off as AI (routeContractAiWalk proves by
// effect that none is missing). Each is pressed on a server whose roles name different models, so a
// new button is judged the day it lands. The same buttons are then pressed on a text-only install, and with AI off.
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AI_OFF_EXTRA_PATHS, AI_OFF_OWN_ANSWER } from "../../src/composition/aiCallRoutes.js";
import { AI_LIMIT_PATHS, AI_LIMIT_PATTERNS } from "../../src/composition/aiRateLimit.js";
import { timeBudget } from "../helpers/poll.js";
import { requestFieldNames } from "./routeInputHarness.js";
import {
  allRoutes,
  call,
  handlerSources,
  idle,
  isCaseRoute,
  succeeded,
  type Route,
} from "./routeContractHarness.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import { candidates, request, seedCase, type Ids } from "./routeContractSeed.js";

const isAiRoute = (rel: string) =>
  AI_LIMIT_PATHS.has(rel) ||
  AI_LIMIT_PATTERNS.some((re) => re.test(rel.replace(/:\w+/g, "x"))) ||
  AI_OFF_EXTRA_PATHS.has(rel) ||
  AI_OFF_OWN_ANSWER.has(rel);
const ENV = { DFIR_AI_AUTO_SYNTHESIZE_MS: "3600000", DFIR_AI_WATSON_REACT_DELAY_SEC: "3600" };
const TEXT_ROLE = {
  DFIR_VISION_MODEL: "vision-model",
  DFIR_AI_MODEL: "",
  DFIR_AI_SYNTH_MODEL: "text-model",
  DFIR_AI_VELO_MODEL: "hunt-model",
};
/** The roles a button's requests may name, by what the button is. Vision only reads pictures. */
function roleModels(key: string): string[] {
  if (key.includes("containment-check")) return ["stub"]; // the decision model (DFIR_JEV_MODEL)
  if (key.includes("hunt")) return ["hunt-model"];
  return key.includes("second-opinion") ? ["text-model", "second"] : ["text-model"];
}
const TEXT_ONLY = { ...TEXT_ROLE, DFIR_VISION_PROVIDER: "", DFIR_VISION_MODEL: "", DFIR_AI_PROVIDER: "" };

/** AI routes that reach no model on the seeded case, so nothing here judges them. */
const NO_MODEL_CALL_HERE: Readonly<Record<string, string>> = {
  "POST /cases/:id/jev/review": "the seeded case gives the review nothing to send",
  "POST /cases/:id/mcp/agent": "runs a command-line agent; none is installed",
  "POST /cases/:id/mcp/agent-upload": "the same agent, over an upload",
  "POST /cases/:id/memory/next-steps": "the seeded case holds no memory-forensics results",
  "POST /cases/:id/second-look": "the seeded case has no super-timeline lead to read again",
  "POST /cases/:id/timeline-gaps/hypothesize": "the seeded timeline has no gap to explain",
};

const server = (env: Record<string, string>) => startContractServer({ env: { ...ENV, ...env } });

async function switchAi(s: ContractServer, caseId: string, enabled: boolean): Promise<void> {
  await call(s.base, { method: "POST", path: `/cases/${caseId}/ai-control`, body: { enabled } });
  await idle(s, caseId);
}

export function aiRoles(half: 0 | 1): void {
  describe(`AI buttons and the model each one uses, half ${half + 1} of 2`, () => {
    const sources = handlerSources();
    const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
    const every = allRoutes().filter(
      (r) => isCaseRoute(r) && r.method === "POST" && isAiRoute(r.path.slice("/cases/:id".length)),
    );
    const writes = every.filter((_, i) => i % 2 === half);
    /** The routes that called a model, with which of their candidate bodies got them there. */
    const buttons = new Map<string, { route: Route; nth: number }>();
    const bodies = (route: Route, ids: Ids) => candidates(route, sources, all, ids);
    let both: ContractServer;
    let textOnly: ContractServer;
    let seeded = 0;

    async function freshCase(s: ContractServer): Promise<{ caseId: string; ids: Ids }> {
      const caseId = `roles-${++seeded}`;
      const ids = await seedCase(s, caseId);
      await switchAi(s, caseId, true);
      return { caseId, ids };
    }

    async function press(
      s: ContractServer,
      route: Route,
      caseId: string,
      ids: Ids,
      body: Record<string, unknown>,
    ) {
      const from = s.asked().length;
      const res = await call(s.base, request(route, caseId, ids, body));
      if (res.status === 202 || s.asked().length > from) await idle(s, caseId);
      return { res, asked: s.asked().slice(from) };
    }

    // Each button found is pressed on the second install at once, while the first goes on, so the two
    // walks share their time. The two installs count their own model calls.
    const dead: Record<string, string> = {};
    let spare: { caseId: string; ids: Ids } | undefined;
    let replays: Promise<void> = Promise.resolve();

    async function replay(key: string, route: Route, nth: number): Promise<void> {
      spare ??= await freshCase(textOnly);
      let out = await press(textOnly, route, spare.caseId, spare.ids, bodies(route, spare.ids)[nth]);
      if (!out.asked.length) {
        spare = await freshCase(textOnly); // an earlier button may have used up what this one needs
        out = await press(textOnly, route, spare.caseId, spare.ids, bodies(route, spare.ids)[nth]);
      }
      if (!out.asked.length) dead[key] = `${out.res.status} ${out.res.body.slice(0, 160)}`;
    }

    beforeAll(async () => {
      [both, textOnly] = await Promise.all([server(TEXT_ROLE), server(TEXT_ONLY)]);
    }, timeBudget(60_000));
    afterAll(async () => {
      await both?.stop();
      await textOnly?.stop();
    });

    it(
      "sends every text request to the text model",
      async () => {
        let on = await freshCase(both);
        const wrong: string[] = [];
        for (const route of writes) {
          for (const [nth, body] of bodies(route, on.ids).entries()) {
            let out = await press(both, route, on.caseId, on.ids, body);
            if (out.res.status === 429) {
              on = await freshCase(both); // this case's AI budget is spent
              out = await press(both, route, on.caseId, on.ids, body);
            }
            if (out.asked.length) {
              buttons.set(route.key, { route, nth });
              replays = replays.then(() => replay(route.key, route, nth));
              replays.catch(() => undefined); // the next test reports it
            }
            for (const a of out.asked)
              if (!a.image && !roleModels(route.key).includes(a.model))
                wrong.push(`${route.key}: ${a.model}`);
            if (out.asked.length || succeeded(out.res)) break;
          }
        }
        expect([...new Set(wrong)]).toEqual([]);
        // The list must match exactly: a button that stops reaching the model is no longer judged.
        const silent = writes.map((r) => r.key).filter((key) => !buttons.has(key));
        expect(silent.sort()).toEqual(
          writes
            .map((r) => r.key)
            .filter((key) => key in NO_MODEL_CALL_HERE)
            .sort(),
        );
      },
      timeBudget(90_000),
    );

    it(
      "runs every text button on an install with no vision model",
      async () => {
        await replays;
        expect(dead).toEqual({});
      },
      timeBudget(90_000),
    );

    it(
      "refuses with a sentence in the same shape when AI is off",
      async () => {
        const on = await freshCase(textOnly);
        await switchAi(textOnly, on.caseId, false);
        const shapes: Record<string, string> = {};
        for (const [key, { route, nth }] of buttons) {
          const { res } = await press(textOnly, route, on.caseId, on.ids, bodies(route, on.ids)[nth]);
          const answer = JSON.parse(res.body || "{}") as Record<string, unknown>;
          const sentence = typeof answer.error === "string" && /\s/.test(answer.error);
          shapes[key] = `${res.status} ${sentence ? "sentence" : Object.keys(answer).sort().join(",")}`;
        }
        // A file upload is kept as evidence and says it was not analyzed (AI_OFF_OWN_ANSWER).
        const other = Object.entries(shapes)
          .filter(([key]) => !/\/import-(csv|log)$/.test(key))
          .filter(([, shape]) => shape !== "409 sentence");
        expect(Object.keys(shapes).length).toBeGreaterThan(6);
        expect(other).toEqual([]);
      },
      timeBudget(60_000),
    );
  });
}
