// GUARDRAIL: a case move pressed twice at once happens once.
//
// Job starts are covered from the source by raceSweep.ts (unguarded-start, late-claim). Archive and
// restore register no job, so they are driven here: every case route named archive or restore.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { caseRoutes } from "./routeInputHarness.js";

const MOVES = caseRoutes()
  .filter((r) => r.method === "post" && /^\/cases\/:id\/(archive|restore)$/.test(r.path))
  .map((r) => r.path)
  .sort();

describe("two starts of one case move", () => {
  let server: GuardServer;
  const caseId = "guard-moves";
  beforeAll(async () => {
    server = await startGuardServer();
    await server.createCase(caseId);
  }, timeBudget(60_000));
  afterAll(() => server?.stop());

  const twice = async (path: string, body: unknown): Promise<number[]> => {
    const url = path.replace(":id", caseId);
    const answers = await Promise.all([server.post(url, body), server.post(url, body)]);
    return answers.map((r) => r.status).sort((a, b) => a - b);
  };
  const succeeded = (statuses: number[]): number => statuses.filter((s) => s < 300).length;

  it("finds both moves", () => {
    expect(MOVES).toEqual(["/cases/:id/archive", "/cases/:id/restore"]);
  });

  it("archive and restore each run once", { timeout: timeBudget(60_000) }, async () => {
    const closed = await fetch(`${server.base}/cases/${caseId}/status`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status: "closed" }),
    });
    expect(closed.ok, await closed.text()).toBe(true);
    const archived = await twice("/cases/:id/archive", { removeFromList: true });
    expect(succeeded(archived), `archive answered ${archived.join(", ")}`).toBe(1);
    const restored = await twice("/cases/:id/restore", {});
    expect(succeeded(restored), `restore answered ${restored.join(", ")}`).toBe(1);
  });
});
