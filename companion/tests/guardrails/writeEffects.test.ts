// GUARDRAIL: a write that changes what the conclusions rest on says so.
//
// "Rests on" is read from the product itself: the "Preview what the AI will see" route answers with
// the exact text the next synthesis would send. Every writing route of a case is pressed on a real
// server; when that text changed and no model was called, the route must have marked the conclusions
// out of date, written an activity entry and told the connected dashboards. Nothing is grouped by
// hand, so a new route is judged the day it lands. Closed and locked cases are routeContractFrozen's
// and routeContractLocked's.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { pollBudget, pollFor, timeBudget } from "../helpers/poll.js";
import { requestFieldNames } from "./routeInputHarness.js";
import {
  allRoutes,
  call,
  handlerSources,
  idle,
  isCaseRoute,
  isRead,
  succeeded,
} from "./routeContractHarness.js";
import { startContractServer, type ContractServer } from "./routeContractServer.js";
import { candidates, request, seedCase, type Ids } from "./routeContractSeed.js";

const CASE = "effects";
/** Changes that say nothing, each with why. An entry that no longer holds fails. None today. */
const QUIET: Readonly<Record<string, { missing: string; why: string }>> = {};
/** Ends, hides or locks the case the walk stands on, or is an import. */
/** Routes that mark although the preview reads the same, each with why. */
const NO_SUCH_ASSET = "the walk names an asset the case does not hold; the edit list is read, not the graph";
const MARKS_ANYWAY: Readonly<Record<string, string>> = {
  "PUT /cases/:id/asset-overrides/assets/:assetId": NO_SUCH_ASSET,
  "DELETE /cases/:id/asset-overrides/assets/:assetId": NO_SUCH_ASSET,
  "POST /cases/:id/asset-overrides/links": NO_SUCH_ASSET,
  "PUT /cases/:id/source-trust": "trust weights act when the answer is folded in, not in the prompt",
};
const SKIPPED =
  /^\/cases\/:id\/(delete|archive|restore|restore-backup|lock|unlock|password|status|ai-control|ai-preview)$|\/import/;

type Effect = "marked out of date" | "activity entry" | "live notice";

describe("a write that changes the conclusions' ground says so", () => {
  let server: ContractServer;
  let ids: Ids;
  let socket: WebSocket;
  let notices = 0;
  const silent: Record<string, Effect[]> = {};
  const changed: string[] = [];
  /** Marked although the next synthesis would read the same. */
  const overmarked: string[] = [];

  const read = (...path: string[]) => {
    const file = join(server.casesRoot, CASE, ...path);
    return existsSync(file) ? readFileSync(file, "utf8") : "";
  };
  const revision = () =>
    (JSON.parse(read("state", "synth-meta.json") || "{}") as { revision?: number }).revision ?? 0;
  const activity = () => read("metadata", "activity.jsonl").split("\n").filter(Boolean).length;

  /** What the next synthesis would send, without the parts that differ from one read to the next. */
  async function ground(): Promise<string> {
    const res = await call(server.base, {
      method: "POST",
      path: `/cases/${CASE}/ai-preview`,
      body: { action: "synthesis" },
    });
    const answer = JSON.parse(res.body) as { call?: unknown; error?: string };
    // An erroring preview would read the same forever, and every later route would pass unjudged.
    expect(answer.call, answer.error).toBeDefined();
    return JSON.stringify(answer.call)
      .replace(/id=[a-z]{8}/g, "id=-")
      .replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z/g, "now");
  }

  beforeAll(async () => {
    server = await startContractServer({
      env: { DFIR_AI_AUTO_SYNTHESIZE_MS: "3600000", DFIR_AI_WATSON_REACT_DELAY_SEC: "3600" },
    });
    ids = await seedCase(server, CASE);
    await call(server.base, {
      method: "POST",
      path: `/cases/${CASE}/ai-control`,
      body: { enabled: false, includeNotebook: true },
    });
    socket = new WebSocket(`${server.base.replace("http", "ws")}/ws?caseId=${CASE}`, { origin: server.base });
    socket.on("message", (data) => {
      if (!String(data).includes('"job')) notices++;
    });
    await new Promise((done, fail) => socket.once("open", done).once("error", fail));
  }, timeBudget(60_000));
  afterAll(async () => {
    socket?.close();
    await server?.stop();
  });

  it(
    "through every writing route of a case",
    async () => {
      const sources = handlerSources();
      const all = requestFieldNames(join(import.meta.dirname, "..", "..", "src", "routes"));
      // Removals last, so the other routes still find what they address.
      const writes = allRoutes()
        .filter((r) => isCaseRoute(r) && !isRead(r) && !SKIPPED.test(r.path))
        .sort((a, b) => Number(a.method === "DELETE") - Number(b.method === "DELETE"));
      expect(await ground()).toBe(await ground()); // control: an unchanged case reads the same
      let before = await ground();
      let reached = 0;
      for (const route of writes) {
        const marked = { revision: revision(), activity: activity(), notices, calls: server.modelCalls() };
        let accepted = false;
        for (const body of candidates(route, sources, all, ids)) {
          const res = await call(server.base, request(route, CASE, ids, body));
          if (res.status === 202 || server.modelCalls() > marked.calls) await idle(server, CASE);
          if (!succeeded(res)) continue;
          accepted = true;
          break;
        }
        if (!accepted) continue;
        reached++;
        await idle(server, CASE);
        const after = await ground();
        const same = after === before;
        before = after;
        // A route that asked the model made new conclusions; it did not leave old ones behind.
        if (server.modelCalls() > marked.calls) continue;
        if (same) {
          if (revision() !== marked.revision) overmarked.push(route.key);
          continue;
        }
        changed.push(route.key);
        const told = await pollFor("a live notice", async () => (notices > marked.notices ? true : null), {
          timeoutMs: pollBudget(1_000),
        }).catch(() => false);
        const missing: Effect[] = [];
        if (revision() === marked.revision) missing.push("marked out of date");
        if (activity() === marked.activity) missing.push("activity entry");
        if (!told) missing.push("live notice");
        if (missing.length) silent[route.key] = missing;
      }
      if (process.env.DEBUG_EFFECTS)
        console.log(JSON.stringify({ walked: writes.length, accepted: reached, changed, silent }, null, 1));
      // Without these the walk no longer changes anything, and the check below proves nothing.
      expect(changed.length).toBeGreaterThan(8);
      expect(changed.some((key) => !silent[key])).toBe(true);
    },
    timeBudget(90_000),
  );

  it("leaves the conclusions alone when the next synthesis would read the same", async () => {
    const send = (method: "POST" | "PATCH" | "PUT", path: string, body: Record<string, unknown>) =>
      call(server.base, { method, path: `/cases/${CASE}${path}`, body });
    const added = await send("POST", "/hypotheses", { title: "held for the bookkeeping check" });
    const other = await send("POST", "/hypotheses", { title: "a second, so that an edit can reorder" });
    expect([added.status, other.status]).toEqual([201, 201]);
    const { id } = JSON.parse(added.body) as { id: string };
    const marked = revision();
    const logged = activity();
    const edit = await send("PATCH", `/hypotheses/${id}`, { assignee: "alice" });
    expect(edit.status).toBe(200);
    await pollFor("the activity entry", async () => (activity() > logged ? true : null));
    expect(revision()).toBe(marked);
    await send("PATCH", `/hypotheses/${id}`, { title: "reworded for the bookkeeping check" });
    expect(revision()).toBeGreaterThan(marked);
    const renamed = revision();
    const rename = await send("PUT", "/asset-overrides/assets/host%3Aacme-wks1", { name: "ACME-WKS2" });
    expect(rename.status).toBe(200);
    expect(revision()).toBeGreaterThan(renamed);
    expect(overmarked.filter((key) => !Object.hasOwn(MARKS_ANYWAY, key))).toEqual([]);
    expect(Object.keys(MARKS_ANYWAY).filter((key) => !overmarked.includes(key))).toEqual([]);
  });

  it("marks, logs and announces each change, or says why not", () => {
    const found = Object.fromEntries(Object.entries(silent).map(([k, v]) => [k, v.join(", ")]));
    const expected = Object.fromEntries(Object.entries(QUIET).map(([k, v]) => [k, v.missing]));
    expect(found).toEqual(expected);
  });
});
