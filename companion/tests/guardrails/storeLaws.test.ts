// GUARDRAIL: things saved at the same moment are all saved.
//
// A store that reads its file, changes the list and writes it back loses one of two saves that overlap.
// It shipped in store after store (#1832, #2760, 70646d47e, 8d587b965). This names no store: it takes every
// path of a case that has both a POST and a GET, finds the ones where a posted text comes back, and then
// posts eight at once.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { caseRoutes } from "./routeInputHarness.js";

const AT_ONCE = 8;
/** Values for the fields a store checks; every other text field carries the token. */
const VALID = {
  type: "other",
  kind: "event",
  status: "open",
  severity: "High",
  reason: "other",
  targetType: "case",
  targetId: "case",
  timestamp: "2026-05-14T12:00:00.000Z",
};
const TEXT_FIELDS =
  "text title name label value ref note notes description question statement author tag path pattern";

const body = (token: string) => ({
  ...Object.fromEntries(TEXT_FIELDS.split(" ").map((f) => [f, token])),
  ...VALID,
});

describe("saves that overlap are all kept", () => {
  let server: GuardServer;
  const caseId = "guard-stores";
  beforeAll(async () => {
    server = await startGuardServer();
    await server.createCase(caseId);
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  it("in every collection of a case", { timeout: timeBudget(60_000) }, async () => {
    const routes = caseRoutes().filter((r) => !r.path.slice("/cases/:id".length).includes(":"));
    const readable = new Set(routes.filter((r) => r.method === "get").map((r) => r.path));
    const both = routes.filter((r) => r.method === "post" && readable.has(r.path));
    const lost: string[] = [];
    const checked: string[] = [];
    for (const { path } of both) {
      const url = path.replace(":id", caseId);
      const read = async (): Promise<string> => (await fetch(server.base + url)).text();
      const add = (token: string): Promise<Response> => server.post(url, body(token));
      if (!(await add("tokenfirst")).ok || !(await read()).includes("tokenfirst")) continue;
      checked.push(path);
      const tokens = Array.from({ length: AT_ONCE }, (_, i) => `tokenatonce${i}x`);
      const answers = await Promise.all(tokens.map(add));
      const accepted = tokens.filter((_, i) => answers[i].ok);
      const text = await read();
      const missing = accepted.filter((t) => !text.includes(t));
      if (accepted.length < AT_ONCE) lost.push(`${path}: ${AT_ONCE - accepted.length} refused`);
      if (missing.length) lost.push(`${path}: answered OK and lost ${missing.length} of ${AT_ONCE}`);
    }
    expect(lost).toEqual([]);
    // Without these the posts no longer come back, and the check above proves nothing.
    expect(checked).toEqual(
      expect.arrayContaining(
        ["false-positive", "comments", "tags", "notebook", "playbook", "hypotheses"].map(
          (n) => `/cases/:id/${n}`,
        ),
      ),
    );
  });

  it("and one case id is given out once", async () => {
    const answers = await Promise.all(
      Array.from({ length: AT_ONCE }, () =>
        server.post("/cases", { caseId: "guard-same", name: "n", investigator: "alice", aiProvider: null }),
      ),
    );
    expect(answers.filter((r) => r.ok)).toHaveLength(1);
  });
});
