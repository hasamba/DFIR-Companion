// GUARDRAIL: a case move pressed twice at once happens once.
//
// Job starts are covered from the source by raceSweep.ts (unguarded-start, late-claim). Here the
// registry is held to what "exclusive" promises, for every kind the source registers that way, and
// the case moves, which register no job, are pressed twice.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { JobManager, type RegisterInput } from "../../src/analysis/jobManager.js";
import { timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { exclusiveKinds } from "./raceSweep.js";
import { caseRoutes } from "./routeInputHarness.js";

const SRC = join(import.meta.dirname, "..", "..", "src");
const KINDS = [
  ...new Set(
    readdirSync(SRC, { recursive: true, encoding: "utf8" })
      .filter((path) => path.endsWith(".ts"))
      .flatMap((path) => exclusiveKinds(path, readFileSync(join(SRC, path), "utf8"))),
  ),
].sort();

describe("an exclusive job", () => {
  it("is found in the source", () => {
    expect(KINDS.length).toBeGreaterThanOrEqual(3);
  });

  it.each(KINDS)("of kind %s has one live run after two starts", async (kind) => {
    const jobs = new JobManager();
    const input = { caseId: "c1", kind, label: kind, cancellable: true, exclusive: true } as RegisterInput;
    for (const job of [jobs.register(input), jobs.register(input)]) job.ready.catch(() => undefined);
    const live = jobs.list("c1").filter((j) => j.status === "queued" || j.status === "running");
    expect(live).toHaveLength(1);
  });
});

describe("a second exclusive start", () => {
  it.each(KINDS)("of kind %s stops the run already under way", async (kind) => {
    const jobs = new JobManager();
    const input = { caseId: "c1", kind, label: kind, cancellable: true, exclusive: true } as RegisterInput;
    const first = jobs.register(input);
    await first.ready;
    jobs.register(input).ready.catch(() => undefined);
    expect(first.signal?.aborted).toBe(true);
  });
});

const MOVES = caseRoutes()
  .filter((r) => r.method === "post" && /^\/cases\/:id\/(archive|restore|delete)$/.test(r.path))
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

  it("finds the moves", () => {
    expect(MOVES).toEqual(["/cases/:id/archive", "/cases/:id/delete", "/cases/:id/restore"]);
  });

  it("archive, restore and delete each run once", { timeout: timeBudget(60_000) }, async () => {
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
    // Delete answers 200 either way; the body says whether this press deleted the case.
    const url = `/cases/${caseId}/delete`;
    const answers = await Promise.all([1, 2].map(() => server.post(url, { archiveFirst: "none" })));
    const bodies = await Promise.all(answers.map((r) => r.text()));
    const gone = bodies.filter((body) => /"deleted":true/.test(body));
    expect(gone, `delete answered ${bodies.join(" | ")}`).toHaveLength(1);
  });
});
