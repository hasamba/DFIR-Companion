// One server and one case at a time: send each writing route, stop where it is held, and judge what
// happens next. routeContractClosedMidway.test.ts runs two of these side by side.
import { join } from "node:path";
import { timeBudget } from "../helpers/poll.js";
import { requestFieldNames } from "./routeInputHarness.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import {
  allRoutes,
  call,
  changes,
  handlerSources,
  idle,
  isCaseRoute,
  isRead,
  quiet,
  succeeded,
  type Call,
  type Reply,
  type Route,
} from "./routeContractHarness.js";
import { candidates, caseIdFields, namesACase, request, seedCase, type Ids } from "./routeContractSeed.js";

/** These close, move, delete or lock the case themselves. */
const ENDS_THE_CASE = /^\/cases\/:id\/(delete|archive|restore|lock|unlock|password|status|ai-control)$/;

export type Phase = "waiting" | "running";

/** A request that was held, with the body that got it there. */
export interface Held {
  route: Route;
  body: Record<string, unknown>;
}

const sources = handlerSources();
const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
export const writingRoutes = allRoutes().filter(
  (r) =>
    !isRead(r) && !ENDS_THE_CASE.test(r.path) && (isCaseRoute(r) || namesACase(sources.get(r.key) ?? "")),
);

export async function midwaySession() {
  const server: ContractServer = await startContractServer({
    holdLock: true,
    noAiLimit: true,
    shortRetries: true, // the waits between tries were most of this file's run time
    // No run of its own accord: a held run must be the one this request started. No lookup retries:
    // the network is off here, and waiting for it adds nothing.
    env: {
      DFIR_AI_AUTO_SYNTHESIZE_MS: "3600000",
      DFIR_AI_WATSON_REACT_DELAY_SEC: "3600",
      DFIR_ENRICH_RETRIES: "0",
      // Nor pacing between lookups that cannot be made: two keyless providers pace by default.
      DFIR_ENRICH_DELAY_MS_NETAPI: "1",
      DFIR_ENRICH_DELAY_MS_VPNDETECTION: "1",
    },
  });
  let caseId = "";
  let ids: Ids = {};
  let cases = 0;
  const folder = () => join(server.casesRoot, caseId);
  const settled = () => quiet(folder(), 40);
  const setStatus = async (status: "open" | "closed") => {
    const res = await call(server.base, {
      method: "PATCH",
      path: `/cases/${caseId}/status`,
      body: { status },
    });
    if (!succeeded(res)) throw new Error(`${status}: ${res.status} ${res.body.slice(0, 200)}`);
  };
  const aiOn = () =>
    call(server.base, { method: "POST", path: `/cases/${caseId}/ai-control`, body: { enabled: true } });
  async function freshCase() {
    caseId = `case-${++cases}`;
    ids = await seedCase(server, caseId);
    await aiOn();
    await idle(server, caseId);
  }

  const bodies = (route: Route) =>
    candidates(route, sources, all, ids, Object.fromEntries(caseIdFields(all).map((f) => [f, caseId]))).map(
      (b) =>
        isCaseRoute(route)
          ? Object.fromEntries(Object.entries(b).filter(([k]) => !/case_?ids?$/i.test(k)))
          : b,
    );
  function ask(route: Route, body: Record<string, unknown>): Call {
    const c = request(route, caseId, ids, body);
    if (isCaseRoute(route)) return { ...c, timeoutMs: 30_000 };
    const named = caseIdFields(all).map((f) => `${f}=${caseId}`);
    return { ...c, path: `${c.path}?${named.join("&")}`, timeoutMs: 30_000 };
  }

  const runningKinds = async (): Promise<string[]> => {
    const res = await call(server.base, { method: "GET", path: `/api/jobs?caseId=${caseId}` });
    const { jobs } = JSON.parse(res.body) as { jobs: { kind: string; status: string }[] };
    return jobs.filter((j) => /queued|running/.test(j.status)).map((j) => j.kind);
  };

  /**
   * Send the request and stop at the first of: it answered, or it is held. A 202 means a job goes on
   * behind the answer, so it is given the time to reach the hold.
   */
  async function send(phase: Phase, c: Call): Promise<{ held: boolean; answer: Promise<Reply> }> {
    let heard = () => {};
    const held = new Promise<"held">((done) => (heard = () => done("held")));
    const stop = phase === "waiting" ? server.lock.onQueued(heard) : server.model.onHeld(heard);
    const answer = call(server.base, c);
    let first: Reply | "held" = await Promise.race([held, answer]);
    if (first !== "held" && first.status === 202) {
      const over = idle(server, caseId).then(() => first as Reply);
      first = await Promise.race([held, over]);
    }
    stop();
    return { held: first === "held", answer };
  }

  /** Send with the hold of this phase on; `held` says whether it stopped there. */
  async function hold(phase: Phase, route: Route, body: Record<string, unknown>) {
    if (phase === "waiting") await server.lock.hold(caseId);
    else server.model.hold();
    return send(phase, ask(route, body));
  }
  const release = (phase: Phase): void =>
    phase === "waiting" ? server.lock.release() : server.model.release();

  /** Every file the case folder gained or lost after the close was saved, and the job kinds caught. */
  async function closeThenRelease(phase: Phase, answer: Promise<Reply>) {
    const kinds = await runningKinds();
    await setStatus("closed");
    const before = await settled();
    release(phase);
    await answer;
    await idle(server, caseId);
    const made = changes(before, await settled());
    await setStatus("open");
    await aiOn(); // the close switched it off
    await idle(server, caseId);
    return { made, kinds };
  }

  /** Every writing route in turn; `judge` is told what changed once its held case was closed. */
  async function walk(phase: Phase, judge: (held: Held, made: string[]) => void) {
    await freshCase();
    const caught: Held[] = [];
    const kinds = new Set<string>();
    for (const route of writingRoutes) {
      for (const body of bodies(route)) {
        const { held, answer } = await hold(phase, route, body);
        if (!held) {
          release(phase);
          if (succeeded(await answer)) break;
          continue;
        }
        caught.push({ route, body });
        const result = await closeThenRelease(phase, answer);
        for (const kind of result.kinds) kinds.add(kind);
        judge({ route, body }, result.made);
        break;
      }
    }
    return { caught, kinds };
  }

  return {
    server,
    walk,
    freshCase,
    hold,
    release,
    settled,
    caseId: () => caseId,
    casesRoot: server.casesRoot,
    idle: () => idle(server, caseId),
    stop: () => server.stop(),
  };
}

export const midwayTimeout = timeBudget(150_000);
