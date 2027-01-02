// GUARDRAIL: a case folder is archived, restored and deleted with no file under it open. Windows
// refuses all three while there is one, the server's own included, so the case stays in the list.
//
// The case is filled with work of every kind and then read through every read route, and the server
// process is asked at the moment of each move what it has open (openFilesProbe.ts, Linux /proc).
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { timeBudget } from "../helpers/poll.js";
import type { FolderStep } from "./openFilesProbe.js";
import { call, idle, isCaseRoute } from "./routeContractHarness.js";
import { frozenCases } from "./routeContractStates.js";

describe.skipIf(!existsSync("/proc/self/fd"))("no file is open under a case folder when it moves", () => {
  const scratch = mkdtempSync(join(tmpdir(), "dfir-open-files-"));
  const log = join(scratch, "steps.jsonl");
  const frozen = frozenCases();
  beforeAll(() => frozen.start(["closed"], { openFilesLog: log }), frozen.timeout);
  afterAll(async () => {
    await frozen.stop();
    rmSync(scratch, { recursive: true, force: true });
  });

  /** Every read of the case, so a handle a read leaves behind is there to be seen. */
  async function readAll(): Promise<void> {
    for (const route of frozen.routes.filter((r) => r.method === "GET" && isCaseRoute(r)))
      for (const c of frozen.asking(route, "closed")) await call(frozen.server().base, c);
    await idle(frozen.server(), "closed");
  }

  /** One lifecycle step, then the folders it moved or removed and what was open under each. */
  async function step(method: string, path: string, body?: unknown): Promise<string[]> {
    const before = existsSync(log) ? readFileSync(log, "utf8").length : 0;
    const res = await call(frozen.server().base, { method, path, body });
    expect(res.status, `${path}: ${res.body.slice(0, 200)}`).toBeLessThan(300);
    const steps = readFileSync(log, "utf8")
      .slice(before)
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as FolderStep);
    expect(steps.length, `${path} moved no folder`).toBeGreaterThan(0);
    return steps.flatMap((s) => s.open.map((file) => `${path}: ${file} open at the ${s.op}`));
  }

  it(
    "archive, restore and delete, each right after the case was worked in",
    async () => {
      await readAll();
      const archived = await step("POST", "/cases/closed/archive", { removeFromList: true });
      await readAll();
      const restored = await step("POST", "/cases/closed/restore");
      await readAll();
      const deleted = await step("POST", "/cases/closed/delete", { archiveFirst: "none" });
      expect([...archived, ...restored, ...deleted]).toEqual([]);
    },
    timeBudget(120_000),
  );
});
