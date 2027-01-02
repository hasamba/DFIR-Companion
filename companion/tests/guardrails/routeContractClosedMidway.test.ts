// GUARDRAIL: what happens while a request or an AI run is unfinished is kept. Once the close of a case
// is saved, nothing in its folder changes; evidence changed under a run stays changed.
//
// routeContractFrozen.test.ts asks a case that is already closed. Here every writing route of the
// route table is sent to an OPEN case, and the case is closed while the request is not finished:
//   waiting    it queues for the case state lock, which the test holds
//   running    its model call is under way, and the stand-in model holds the answer
// Then the close is saved, the folder is hashed, the held work goes on, and the folder is hashed
// again. The running ones are sent once more to an open case, and evidence is edited under them
// (concurrentEdit.ts). Nothing is grouped by hand: which routes queue or call a model is learnt from what they do,
// so a new one is judged the day it lands, and every job kind must have been caught running or say why.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { JOB_KINDS, type JobKind } from "../../src/analysis/jobRegistry.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { timeBudget } from "../helpers/poll.js";
import { midwaySession, midwayTimeout, writingRoutes, type Held, type Phase } from "./closedMidwayWalk.js";
import { ALLOWED_WRITES } from "./routeContractStates.js";
import { editEvidence } from "./concurrentEdit.js";

/** Operating records, not case content: what the server did and what it cost, closed or not. */
const RECORDS = /^(logs\/|state\/(jobs\.sqlite|ai-cost\.json)$)/;

const IMPORT = {
  files:
    /^(state\/(investigation\.sqlite|import-meta\.json|synth-meta\.json|watson-chat\.json|analysis-runs\/)|metadata\/activity\.jsonl$)/,
  why: "an import accepted while the case was open finishes and is recorded",
};
const AI_READ = {
  files: /^metadata\/activity\.jsonl$/,
  why: "a read sent as POST, which a closed case answers too: it records that it ran",
};
const STOPPED_CHAT = {
  files: /^state\/watson-(chat\.json|history\.jsonl)$/,
  why: "the chat says that the close stopped the answer",
};
const ACCEPTED = "what follows from a decision accepted while the case was open";

/**
 * What a request that started on an open case may still write after the close, and why. Each entry is
 * a product decision. Whether a run uses one depends on how far a held request got before the close, so an
 * unused entry is reported, not failed; an entry for a route that is gone fails.
 */
const FINISHES: Readonly<Record<string, { files: RegExp; why: string }>> = {
  "POST /cases/:id/import": IMPORT,
  "POST /cases/:id/import-csv": IMPORT,
  "POST /cases/:id/import-log": IMPORT,
  "POST /cases/:id/import-velociraptor": IMPORT,
  "POST /cases/:id/import-leapp": IMPORT,
  "POST /cases/:id/import-wazuh": IMPORT,
  "POST /cases/:id/translate-query": AI_READ,
  "POST /cases/:id/tagger/suggest-rule": AI_READ,
  "POST /cases/:id/false-positive": { files: /^state\/synth-meta\.json$/, why: ACCEPTED },
  "POST /cases/:id/second-opinion/apply-all": { files: /^metadata\/activity\.jsonl$/, why: ACCEPTED },
  "POST /cases/:id/watson/message": STOPPED_CHAT,
  "POST /cases/:id/watson/paste": STOPPED_CHAT,
};

/** Job kinds no walk here catches unfinished, and why. A new kind fails until a route drives it. */
const NOT_CAUGHT: Readonly<Partial<Record<JobKind, string>>> = {
  "cloud-collect": "needs a cloud account; a running collection refuses the close",
  "indicator-check": "answers before it could be held, and saves nothing on a closed case ",
  mcp: "needs an MCP server or a command-line agent; none is set up here",
  "siem-search": "needs a CrowdStrike connection; none is set up here",
  "sigma-regrade": "refused here: the seeded rows have no stored Sigma input to re-grade",
};

type Session = Awaited<ReturnType<typeof midwaySession>>;

/** What changed under the run of each held request, and how many of them saved the case afterwards. */
async function editedUnderRuns(session: Session, runs: AsyncIterable<Held>) {
  await session.freshCase();
  const store = new StateStore(new CaseStore(session.casesRoot));
  const lost: string[] = [];
  let saved = 0;
  let round = 0;
  for await (const { route, body } of runs) {
    const { held, answer } = await session.hold("running", route, body);
    if (!held) {
      session.release("running");
      await answer;
      continue;
    }
    const edit = await editEvidence(store, session.caseId(), ++round);
    session.release("running");
    await answer;
    await session.idle();
    await session.settled();
    const after = await store.load(session.caseId());
    if (after.updatedAt !== edit.updatedAt) saved++;
    for (const what of edit.lost(after)) lost.push(`${route.key}: ${what}`);
  }
  return { lost, saved };
}

/** Held requests handed from the walk that finds them to the server that sends them again. */
function handOver() {
  const found: Held[] = [];
  let more = () => {};
  let done = false;
  async function* each() {
    for (let i = 0; ; i++) {
      while (i >= found.length && !done) await new Promise<void>((next) => (more = next));
      if (i >= found.length) return;
      yield found[i];
    }
  }
  const add = (held: Held) => (found.push(held), more());
  const end = () => ((done = true), more());
  return { add, end, each };
}

describe("a case closed, or edited, while work on it is unfinished", () => {
  const sessions: Partial<Record<Phase | "editing", Session>> = {};
  const used = new Set<string>();
  const kinds = new Set<string>();
  const runs = handOver();
  let edited: ReturnType<typeof editedUnderRuns>;

  beforeAll(async () => {
    // Together: each is a server to start and wait for.
    [sessions.waiting, sessions.running, sessions.editing] = await Promise.all([
      midwaySession(),
      midwaySession(),
      midwaySession(),
    ]);
  }, timeBudget(60_000));
  afterAll(async () => {
    await sessions.waiting?.stop();
    await sessions.running?.stop();
    await sessions.editing?.stop();
  });

  /** One walk: what each held request changed in the closed case that no allowance covers. */
  async function judged(phase: Phase) {
    const bad: string[] = [];
    const { caught, kinds: seen } = await sessions[phase]!.walk(phase, (held, made) => {
      const { route } = held;
      if (phase === "running") runs.add(held);
      const unexplained = made.filter((path) => {
        const bare = path.replace(/^[+-]/, "");
        if (RECORDS.test(bare) || ALLOWED_WRITES[route.key]?.files.test(bare)) return false;
        if (!FINISHES[route.key]?.files.test(bare)) return true;
        used.add(route.key);
        return false;
      });
      if (unexplained.length)
        bad.push(`${route.key} (closed while ${phase}) changed ${unexplained.join(", ")}`);
    });
    for (const kind of seen) kinds.add(kind);
    return { bad, caught };
  }

  it(
    "a request that waits for the case lock, or for its model, writes nothing once the case is closed",
    async () => {
      // Three servers, side by side: the two walks, and the runs sent again with evidence edited under
      // them, each as soon as its walk has found it.
      edited = editedUnderRuns(sessions.editing!, runs.each());
      const [waiting, running] = await Promise.all([
        judged("waiting"),
        judged("running").finally(() => runs.end()),
      ]);
      expect([...waiting.bad, ...running.bad]).toEqual([]);
      expect(writingRoutes.length).toBeGreaterThan(300);
      expect(waiting.caught.length).toBeGreaterThan(30);
      expect(running.caught.length).toBeGreaterThan(7);
    },
    midwayTimeout,
  );

  it(
    "evidence changed while a run waits for its model is still changed after the run",
    async () => {
      const { lost, saved } = await edited;
      expect(lost).toEqual([]);
      expect(saved, "runs that saved the case over the edit").toBeGreaterThan(2);
    },
    midwayTimeout,
  );

  it("caught every kind of job unfinished, and every allowance names a route", () => {
    expect(
      JOB_KINDS.filter((k) => !kinds.has(k)).sort(),
      "job kinds no walk caught unfinished, against NOT_CAUGHT",
    ).toEqual(Object.keys(NOT_CAUGHT).sort());
    const routes = new Set(writingRoutes.map((r) => r.key));
    expect(
      Object.keys(FINISHES).filter((key) => !routes.has(key)),
      "FINISHES entries for routes that are gone",
    ).toEqual([]);
    const unused = Object.keys(FINISHES).filter((key) => !used.has(key));
    if (unused.length) process.stdout.write(`FINISHES entries not used in this run: ${unused.join(", ")}\n`);
  });
});
