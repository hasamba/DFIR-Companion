// GUARDRAIL: with anonymization on, no seeded name, address or password leaves by any exit.
//
// A real server gets a seeded case and EVERY route of the route inventory is asked. A local stub stands
// for every model, so each request that would leave is read. The same drive with anonymization off is
// the control: an exit or a value the control does not see proves nothing and fails.
//
// Exits held: every model request (chat and decision model), the redacted case package, the support
// bundle, the log files and console, and every error answer.
// Not held here: pushes to a ticketing or case system (the docs do not call them masked), the MCP agent
// (documented as unmasked), and the Telegram mirror (needs a connected chat).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { aiCallSites } from "./aiLabels.js";
import { CANARIES, NOT_ASKED, SECRET, allRoutes, askEveryRoute, seedCase } from "./exitCase.js";
import { startExitServer, startStub, type ExitServer, type Stub } from "./exitHarness.js";

/** A model answer the pipeline accepts, so a call is not retried and the calls that follow one run. */
const answer = (findings: object[]) => ({
  findings,
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsResolved: [],
  timelineNote: "",
  timelineSignificance: "medium",
  forensicEvents: [],
  summary: "s",
  attackerPath: "",
  keyQuestions: [],
  nextSteps: [],
});
const completion = (content: object) =>
  JSON.stringify({
    id: "x",
    object: "chat.completion",
    model: "stub",
    choices: [
      { index: 0, message: { role: "assistant", content: JSON.stringify(content) }, finish_reason: "stop" },
    ],
    usage: { prompt_tokens: 1, completion_tokens: 1 },
  });
const EXTRA = {
  id: "f9",
  severity: "Critical",
  title: "Second model finding",
  description: "seen only by the second model",
  relatedIocs: [],
  mitreTechniques: ["T1059"],
};
/** The second-opinion model disagrees, so the referee has something to settle. */
const reply = (body: string) => completion(answer(body.includes('"stub2"') ? [EXTRA] : []));

/** AI calls the drive does not reach, each with why. One that is reached fails: delete its line. */
const NOT_DRIVEN: Readonly<Record<string, string>> = {
  extract: "reads a posted screenshot; the drive posts none, and the pixel redaction is another exit",
  "fp-similarity": "the drive's request gets the deterministic answer; the AI variant needs other fields",
  "finding-tasks": "needs findings with no playbook task, which the drive's playbook calls do not leave",
  "suggest-language-hunts": "needs evidence from a tool with its own hunt language",
  "suggest-playbook-language-hunts": "needs evidence from a tool with its own hunt language",
  "memory-next-steps": "needs memory-forensics events",
  "hypothesize-gaps": "needs a flagged timeline gap",
};

/** Calls whose label is computed; the labels behind them are literals elsewhere or listed above. */
const COMPUTED_LABELS = [
  "analysis/ai/aiContext.ts kind",
  "analysis/ai/extraction.ts spec.kind",
  "analysis/ai/gateBindings.ts label",
  "analysis/ai/gateBindings.ts label",
  "analysis/ai/hunts.ts kind",
  "analysis/ai/viewReports.ts kind",
];

/** Values that do leave in a request outside the model calls today. It may only shrink. */
const LEAVES_ELSEWHERE: Readonly<Record<string, string>> = {
  host: "a domain indicator on an internal .local name is looked up at netapi.com (keyless enrichment)",
  domain: "the same lookup: isInternalTarget() holds back private addresses, not internal domain names",
};

/** Exports that must be masked: every route whose path says so. */
const MASKED_EXPORT = /redacted|support-bundle/;

interface Run {
  server: ExitServer;
  stub: Stub;
}

async function drive(anonymize: "on" | "off"): Promise<Run> {
  const stub = await startStub((sent) => ({ status: 200, body: reply(sent.body) }));
  const env: Record<string, string> = {
    DFIR_ANONYMIZE: anonymize,
    DFIR_LOG_LEVEL: "debug",
    DFIR_OCR_SEARCH: "off",
    DFIR_JEV_ENABLED: "1",
    DFIR_JEV_KEY: "stub",
    DFIR_JEV_BASE_URL: `${stub.origin}/jev`,
  };
  for (const role of ["AI", "AI_SYNTH", "VISION", "AI_SECOND_OPINION", "AI_WATSON", "AI_VELO", "AI_LIGHT"])
    Object.assign(env, {
      [`DFIR_${role}_PROVIDER`]: "openai",
      [`DFIR_${role}_BASE_URL`]: `${stub.origin}/v1`,
      [`DFIR_${role}_KEY`]: "stub",
      [`DFIR_${role}_MODEL`]: role === "AI_SECOND_OPINION" ? "stub2" : "stub",
    });
  const server = await startExitServer(env, stub.origin);
  await seedCase(server);
  await askEveryRoute(server, stub);
  return { server, stub };
}

const holds = (text: string, value: string) => text.toLowerCase().includes(value.toLowerCase());
const canaries = Object.entries(CANARIES);
const modelText = (run: Run) => run.stub.sent.map((s) => `${s.url}\n${s.body}`).join("\n");
const leftElsewhere = (run: Run) =>
  run.server
    .elsewhere()
    .map((s) => `${s.url}\n${s.body}`)
    .join("\n");
const exports = (run: Run) =>
  run.server.answers.filter((a) => MASKED_EXPORT.test(a.path) && a.status === 200);
const usedLabels = (run: Run) =>
  new Set(
    run.server.written().flatMap((f) => [...f.text.matchAll(/AI call \[([\w-]+)\] done/g)].map((m) => m[1])),
  );

describe("nothing private leaves a case with anonymization on", () => {
  let on: Run;
  let off: Run;
  beforeAll(async () => {
    [on, off] = await Promise.all([drive("on"), drive("off")]);
  }, timeBudget(180_000));
  afterAll(async () => {
    for (const run of [on, off]) {
      await run?.server.stop();
      await run?.stub.close();
    }
  });

  it("asks every route but the ones it lists a reason for", () => {
    for (const [re] of NOT_ASKED) expect(allRoutes().some(([, path]) => re.test(path))).toBe(true);
    expect(on.server.answers.length).toBeGreaterThan(allRoutes().length / 2);
  });

  it("reaches every AI call of the source, or says why not", () => {
    const { labels, computed } = aiCallSites();
    const used = usedLabels(off);
    expect([...labels].filter((l) => !used.has(l) && !NOT_DRIVEN[l])).toEqual([]);
    expect(Object.keys(NOT_DRIVEN).filter((l) => used.has(l) || !labels.has(l))).toEqual([]);
    // A computed label cannot be read from the source: a new one shows here and needs a look.
    expect(computed).toEqual(COMPUTED_LABELS);
  });

  it("sends the model no seeded value", () => {
    for (const [kind, value] of canaries) {
      expect(holds(modelText(off), value), `control: the ${kind} never reached a model`).toBe(true);
      const leaked = on.stub.sent.filter((s) => holds(s.body + s.url, value));
      expect(
        leaked.map((s) =>
          s.body.slice(Math.max(0, s.body.toLowerCase().indexOf(value.toLowerCase()) - 200)).slice(0, 400),
        ),
        `the ${kind} reached a model in clear`,
      ).toEqual([]);
    }
  });

  it("sends no seeded value anywhere else either", () => {
    const left = canaries.filter(([, value]) => holds(leftElsewhere(on), value)).map(([kind]) => kind);
    expect(left).toEqual(Object.keys(LEAVES_ELSEWHERE));
  });

  it("puts no seeded value in a redacted export or the support bundle", () => {
    const routes = allRoutes().filter(([, path]) => MASKED_EXPORT.test(path));
    expect(routes.length).toBeGreaterThan(1);
    expect(new Set(exports(on).map((a) => a.path)).size).toBe(routes.length);
    for (const [kind, value] of canaries) {
      const where = exports(on).filter((a) => holds(a.text, value));
      expect(
        where.map(
          (a) =>
            `${a.path}: ${a.text.slice(Math.max(0, a.text.toLowerCase().indexOf(value.toLowerCase()) - 150)).slice(0, 300)}`,
        ),
        `the ${kind} is in a masked export`,
      ).toEqual([]);
    }
  });

  it("writes the password to no log file and no error answer", () => {
    const logs = on.server.written().filter((f) => /^(logs[\\/]|console\.log$)|\.log$/.test(f.file));
    expect(logs.length).toBeGreaterThan(0);
    expect(logs.filter((f) => holds(f.text, SECRET)).map((f) => f.file)).toEqual([]);
    const errors = on.server.answers.filter((a) => a.status >= 400);
    expect(errors.length).toBeGreaterThan(20);
    expect(errors.filter((a) => holds(a.text, SECRET)).map((a) => `${a.method} ${a.path}`)).toEqual([]);
  });
});
