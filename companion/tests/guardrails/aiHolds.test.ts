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
const AI_ROUTES = allRoutes()
  .filter(([method, path]) => method === "post" && path.startsWith("/cases/:id/") && isAi(relative(path)))
  .map(([, path]) => path);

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
  const answer = await server.ask("post", concrete(path, caseId), BODY);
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
    const env: Record<string, string> = { DFIR_ANONYMIZE: "on", DFIR_PRESIDIO_URL: stub.origin };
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
    await seedTwoNames(server, "two-names");
    for (const path of AI_ROUTES) merge.set(path, await ask(server, stub, path, "two-names"));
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

  it("has every dashboard button that can be held show the hold", () => {
    const bare = [
      ...unhandled(
        holds(presidio, "presidio_approval_required"),
        /presidioHold|presidio_approval_required|fpHeld/,
      ),
      ...unhandled(holds(merge, "host_merge_decision_required"), /hostMergeHold|host_merge_decision|fpHeld/),
    ];
    expect(bare).toEqual([]);
    expect(scanned.size).toBeGreaterThan(12);
  });
});

const SCRIPTS = join(import.meta.dirname, "../../../public/js");
/** From a request's address to the code that reads its answer. */
const READS_WITHIN = 60;
const HELPER_LINES = 12;
const scanned = new Set<string>();

/** "script: route" for every POST of a held route whose answer is read without the hold check. */
function unhandled(held: readonly [string, Held][], check: RegExp): string[] {
  const scripts = readdirSync(SCRIPTS)
    .filter((f) => f.endsWith(".js"))
    .map((f) => [f, readFileSync(join(SCRIPTS, f), "utf8")] as const);
  return held.flatMap(([path]) => {
    const tail = relative(path)
      .replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
      .replace(/:\w+/g, "\\$\\{[^}]+\\}");
    const address = new RegExp(`\`/cases/\\$\\{[^\`]*?\\}${tail}[\`?]`);
    return scripts.flatMap(([name, text]) => {
      const lines = text.split("\n");
      return lines.flatMap((line, i) => {
        const window = lines.slice(Math.max(0, i - 5), i + READS_WITHIN).join("\n");
        const posts = address.test(line) && /POST|postJson|post\(/i.test(window);
        // A request sent through the script's own helper is read by the helper.
        const helper = /(\w+)\(`\/cases\//.exec(line)?.[1];
        const at = helper ? lines.findIndex((l) => l.includes(`function ${helper}(`)) : -1;
        const read = at < 0 ? window : `${window}\n${lines.slice(at, at + HELPER_LINES).join("\n")}`;
        if (posts) scanned.add(`${name}: ${relative(path)}`);
        return posts && !check.test(read) ? [`${name}: ${relative(path)}`] : [];
      });
    });
  });
}
