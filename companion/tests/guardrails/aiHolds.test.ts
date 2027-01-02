// GUARDRAIL: when a gate holds an AI call, every AI route says so in a sentence, and every dashboard
// button that calls it shows the hold instead of the error code.
//
// A stub Presidio finds a new value in every text, so any route that builds a model request is held. A
// second case has one host under two names, which holds synthesis for a merge decision. The AI routes are
// read from the route inventory and the lists that meter and switch them.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AI_OFF_EXTRA_PATHS, AI_OFF_OWN_ANSWER } from "../../src/composition/aiCallRoutes.js";
import { AI_LIMIT_PATHS, AI_LIMIT_PATTERNS } from "../../src/composition/aiRateLimit.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { pollFor, timeBudget } from "../helpers/poll.js";
import { BODY, allRoutes, concrete, seedCase } from "./exitCase.js";
import { startExitServer, startStub, type ExitServer, type Stub } from "./exitHarness.js";

const relative = (path: string): string => path.replace(/^\/cases\/:id/, "");
const isAi = (rel: string): boolean =>
  AI_LIMIT_PATHS.has(rel) ||
  AI_LIMIT_PATTERNS.some((re) => re.test(rel.replace(/:\w+/g, "x1"))) ||
  AI_OFF_EXTRA_PATHS.has(rel) ||
  AI_OFF_OWN_ANSWER.has(rel);
const AI_ROUTES = [
  ...new Set(
    allRoutes()
      .filter(([method, path]) => method === "post" && path.startsWith("/cases/:id/") && isAi(relative(path)))
      .map(([, path]) => path),
  ),
];

const SENTENCE = /^[A-Z][^_]* [^_]*\.$/;
/** A case may ask the model 20 times a minute, so each case takes this many routes. */
const PER_CASE = 15;

interface Held {
  readonly status: number;
  readonly body: { error?: string; message?: string };
  readonly reachedModel: boolean;
}

const models = (stub: Stub): number => stub.sent.filter((s) => s.url.includes("/chat/completions")).length;

async function ask(server: ExitServer, stub: Stub, path: string, caseId: string): Promise<Held> {
  const before = models(stub);
  const answer = await server.ask("post", concrete(path, caseId), { ...BODY, ai: true });
  await server.idle(caseId);
  const body = answer.text.startsWith("{") ? (JSON.parse(answer.text) as Held["body"]) : {};
  return { status: answer.status, body, reachedModel: models(stub) > before };
}

/** One host named short and in full, so synthesis asks for a merge decision first. */
async function seedTwoNames(server: ExitServer, caseId: string): Promise<void> {
  await server.ask("post", "/cases", { caseId, name: "n", investigator: "alice", aiProvider: null });
  await server.ask("post", `/cases/${caseId}/ai-control`, { enabled: true });
  const state = {
    ...emptyState(caseId),
    forensicTimeline: ["ACME-DC01", "ACME-DC01.acme.example"].map((asset, i) => ({
      id: `e${i}`,
      timestamp: `2026-05-14T1${i}:00:00Z`,
      description: "Process Create: whoami",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset,
    })),
  };
  const store = new StateStore(new CaseStore(server.casesRoot));
  await pollFor("the case database to be free for the seed", () =>
    store.save(state as never).then(
      () => true,
      (err: unknown) => {
        if (/database is locked/.test(String(err))) return null;
        throw err;
      },
    ),
  );
}

/** Routes that reached a model although Presidio found a new value, each with why. */
const NOT_HELD: Readonly<Record<string, string>> = {};

/** Runs a command-line agent on unmasked output, behind its own warning (#1952). No Presidio gate. */
const NO_PRESIDIO_GATE = ["/mcp/agent", "/mcp/agent-upload"];

/** AI routes this case does not bring to a hold. Their dashboard callers are judged all the same. */
const NOT_HELD_HERE: Readonly<Record<string, string>> = {
  "/import-csv": "answers 202 before the model call: the hold is on the analysis job",
  "/import-log": "as /import-csv",
  "/jev/review": "the seeded case gives the review nothing to send",
  "/mcp/agent": "no Presidio gate (NO_PRESIDIO_GATE)",
  "/mcp/agent-upload": "no Presidio gate (NO_PRESIDIO_GATE)",
  "/memory/next-steps": "the seeded case holds no memory-forensics results",
  "/second-look": "the seeded case has no super-timeline lead to read again",
  "/second-opinion/referee": "needs a finished second opinion, which the hold prevents",
  "/sessions/:sid/summary": "the seeded case has no session with that id",
  "/starred-report": "the seeded case has nothing starred",
  "/view-summary": "the walk's filters match no event",
  "/timeline-gaps/hypothesize": "the seeded timeline has no gap to explain",
};
/** AI routes whose request the address scan pairs with no script, each with who reads the answer. */
const NO_CALLER: Readonly<Record<string, string>> = {
  "/import-csv": "no dashboard button: the dashboard uploads through the import routes",
  "/import-log": "as /import-csv",
  "/mcp/agent": "no Presidio gate (NO_PRESIDIO_GATE)",
  "/mcp/agent-upload": "no Presidio gate (NO_PRESIDIO_GATE)",
  "/watson/message": "sent through post(case, path); failure() in dashboard-watson.js reads the hold",
  "/watson/paste": "as /watson/message",
};

const presidio = new Map<string, Held>();
const merge = new Map<string, Held>();

describe("a held AI call", () => {
  let server: ExitServer;
  let stub: Stub;

  beforeAll(async () => {
    stub = await startStub((sent) => ({
      status: 200,
      body: sent.url.endsWith("/analyze")
        ? JSON.stringify([{ entity_type: "PERSON", start: 0, end: 12, score: 0.99 }])
        : JSON.stringify({ choices: [{ message: { content: "{}" }, finish_reason: "stop" }] }),
    }));
    const env: Record<string, string> = {
      DFIR_ANONYMIZE: "on",
      DFIR_PRESIDIO_URL: stub.origin,
      DFIR_JEV_ENABLED: "1",
      DFIR_JEV_BASE_URL: `${stub.origin}/v1`,
      DFIR_JEV_KEY: "stub",
      DFIR_JEV_MODEL: "stub",
    };
    for (const role of ["AI", "AI_SYNTH", "VISION", "AI_SECOND_OPINION", "AI_WATSON"])
      Object.assign(env, {
        [`DFIR_${role}_PROVIDER`]: "openai",
        [`DFIR_${role}_BASE_URL`]: `${stub.origin}/v1`,
        [`DFIR_${role}_KEY`]: "stub",
        [`DFIR_${role}_MODEL`]: "stub",
      });
    server = await startExitServer(env, stub.origin);
    for (let from = 0; from < AI_ROUTES.length; from += PER_CASE) {
      const caseId = `held${from}`;
      await seedCase(server, caseId);
      for (const path of AI_ROUTES.slice(from, from + PER_CASE))
        presidio.set(path, await ask(server, stub, path, caseId));
    }
    for (let from = 0; from < AI_ROUTES.length; from += PER_CASE) {
      const caseId = `two-names${from}`;
      await seedTwoNames(server, caseId);
      for (const path of AI_ROUTES.slice(from, from + PER_CASE))
        merge.set(path, await ask(server, stub, path, caseId));
    }
  }, timeBudget(150_000));
  afterAll(async () => {
    await server?.stop();
    await stub?.close();
  });

  const holds = (answers: Map<string, Held>, code: string): [string, Held][] =>
    [...answers].filter(([, a]) => a.status === 409 && a.body.error === code);

  it("sends the model nothing Presidio has not cleared, or says why not", () => {
    const sent = [...presidio].filter(([, a]) => a.reachedModel).map(([path]) => path);
    expect(sent.filter((p) => !NOT_HELD[p])).toEqual([]);
    expect(Object.keys(NOT_HELD).filter((p) => !sent.includes(p))).toEqual([]);
  });

  it("answers a Presidio hold with a sentence", () => {
    const held = holds(presidio, "presidio_approval_required");
    expect(held.length).toBeGreaterThan(10);
    expect(held.filter(([, a]) => !SENTENCE.test(a.body.message ?? "")).map(([p]) => p)).toEqual([]);
  });

  it("answers a host-merge hold with a sentence", () => {
    const held = holds(merge, "host_merge_decision_required");
    expect(held.length).toBeGreaterThan(2);
    expect(held.filter(([, a]) => !SENTENCE.test(a.body.message ?? "")).map(([p]) => p)).toEqual([]);
  });

  it("holds every AI route, or says why not", () => {
    const answers = [...presidio, ...merge];
    expect(answers.filter(([, a]) => a.status === 429).map(([p]) => p)).toEqual([]);
    // A route that catches a gate itself and answers something else hides the hold.
    const swallowed = answers.filter(
      ([, a]) => a.status !== 409 && /awaiting (approval|a merge decision)/.test(JSON.stringify(a.body)),
    );
    expect(swallowed.map(([p]) => p)).toEqual([]);
    const held = new Set(holds(presidio, "presidio_approval_required").map(([p]) => p));
    const open = AI_ROUTES.filter((p) => !held.has(p)).map(relative);
    expect(open.sort()).toEqual(Object.keys(NOT_HELD_HERE).sort());
  });

  it("has every dashboard button of an AI route show the hold", () => {
    const merged = holds(merge, "host_merge_decision_required").map(([p]) => p);
    const checks = [
      // Every AI route can be held by Presidio, whether or not this case reached it.
      ...unhandled(
        AI_ROUTES.filter((p) => !NO_PRESIDIO_GATE.includes(relative(p))),
        /presidioHold|presidio_approval_required|fpHeld/,
      ),
      // Only a run that re-reads the timeline stops for a duplicate host.
      ...unhandled(
        [...merged, "/cases/:id/second-look", "/cases/:id/second-opinion/referee"],
        /hostMergeHold|host_merge_decision|fpHeld/,
      ),
    ];
    expect(checks).toEqual([]);
    const uncalled = AI_ROUTES.map(relative).filter((p) => !called.has(p));
    expect(uncalled.sort()).toEqual(Object.keys(NO_CALLER).sort());
    expect(readFileSync(join(SCRIPTS, "dashboard-watson.js"), "utf8")).toContain(
      "presidio_approval_required",
    );
  });
});

const SCRIPTS = join(import.meta.dirname, "../../../public/js");
/** From a request's address to the code that reads its answer. */
const READS_WITHIN = 60;
const HELPER_LINES = 12;
const called = new Set<string>();

/** "script: route" for every POST of a held route whose answer is read without the hold check. */
function unhandled(routes: readonly string[], check: RegExp): string[] {
  // Only the lines that name a case route can match, so no other line is tried.
  const scripts = readdirSync(SCRIPTS)
    .filter((f) => f.endsWith(".js"))
    .map((f) => [f, readFileSync(join(SCRIPTS, f), "utf8").split("\n")] as const);
  return routes.flatMap((path) => {
    const tail = relative(path)
      .replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
      .replace(/:\w+/g, "\\$\\{[^}]+\\}");
    const address = new RegExp(`\`/cases/\\$\\{[^\`]*?\\}${tail}[\`?]`);
    return scripts.flatMap(([name, lines]) => {
      return lines.flatMap((line, i) => {
        if (!line.includes("/cases/") || !address.test(line)) return [];
        const window = lines.slice(Math.max(0, i - 5), i + READS_WITHIN).join("\n");
        const posts = /POST|postJson|post\(/i.test(window);
        // A request sent through the script's own helper is read by the helper.
        const helper = /(\w+)\(`\/cases\//.exec(line)?.[1];
        const at = helper ? lines.findIndex((l) => l.includes(`function ${helper}(`)) : -1;
        const read = at < 0 ? window : `${window}\n${lines.slice(at, at + HELPER_LINES).join("\n")}`;
        if (posts) called.add(relative(path));
        return posts && !check.test(read) ? [`${name}: ${relative(path)}`] : [];
      });
    });
  });
}
