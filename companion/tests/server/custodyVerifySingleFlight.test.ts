import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { CustodyStore, type CustodyMismatch } from "../../src/analysis/custody.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createApp } from "../../src/server.js";
import { pollFor } from "../helpers/poll.js";

// #3195: GET /cases/:id/custody/verify re-hashes every artifact on each call. It is not behind the
// heavy-read gate (a multi-minute re-hash would hold a slot the case-open reads need), so concurrent
// calls for one case share ONE run and its answer. There is no time cache: a press of "Verify now"
// after a run has finished always starts a fresh re-hash.

function deferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

let app: ReturnType<typeof createApp>;
let custody: CustodyStore;
let activity: ActivityLogStore;
let cases: CaseStore;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-custodyverify-sf-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await cases.createCase({ caseId: "c2", name: "n", investigator: "i", aiProvider: null });
  custody = new CustodyStore(cases);
  activity = new ActivityLogStore(cases);
  app = createApp(cases, { custodyStore: custody, activityLogStore: activity });
});

afterEach(() => vi.restoreAllMocks());

async function until(check: () => boolean): Promise<void> {
  const end = Date.now() + 5_000;
  while (!check()) {
    if (Date.now() > end) throw new Error("condition not reached");
    await new Promise((r) => setTimeout(r, 5));
  }
}

/** Counts settled case-exists checks: once both callers' checks settle, both have joined or started. */
function trackCaseChecks(): () => number {
  const original = cases.caseExists.bind(cases);
  let settled = 0;
  vi.spyOn(cases, "caseExists").mockImplementation(async (id: string) => {
    try {
      return await original(id);
    } finally {
      settled++;
    }
  });
  return () => settled;
}

/** Wait until both callers are past their case check and the macrotask after it has run. */
async function bothJoined(settled: () => number): Promise<void> {
  await until(() => settled() >= 2);
  await new Promise((r) => setTimeout(r, 0));
}

const verifyEntries = async (caseId: string) =>
  (await activity.load(caseId)).filter((e) => e.action === "custody-verify");

describe("GET /cases/:id/custody/verify single-flight (#3195)", () => {
  it("concurrent calls for one case share one run, one answer and one activity line", async () => {
    const run = deferred<CustodyMismatch[]>();
    const integrity = vi.spyOn(custody, "verifyIntegrity").mockReturnValue(run.promise);
    const settled = trackCaseChecks();
    const first = request(app)
      .get("/cases/c1/custody/verify")
      .then((r) => r);
    const second = request(app)
      .get("/cases/c1/custody/verify")
      .then((r) => r);
    await bothJoined(settled);
    run.resolve([]);
    const [a, b] = await Promise.all([first, second]);
    expect(integrity).toHaveBeenCalledTimes(1);
    expect(a.status).toBe(200);
    expect(b.body).toEqual(a.body);
    // The activity line is written after the answer: wait for it, then check there is only one.
    await pollFor("the custody-verify activity line", async () =>
      (await verifyEntries("c1")).length > 0 ? true : undefined,
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(await verifyEntries("c1")).toHaveLength(1);
  });

  it("starts a fresh run once the previous one has finished (no time cache)", async () => {
    const integrity = vi.spyOn(custody, "verifyIntegrity").mockResolvedValue([]);
    await request(app).get("/cases/c1/custody/verify");
    await request(app).get("/cases/c1/custody/verify");
    expect(integrity).toHaveBeenCalledTimes(2);
  });

  it("does not share a run across cases", async () => {
    const run = deferred<CustodyMismatch[]>();
    const integrity = vi.spyOn(custody, "verifyIntegrity").mockReturnValue(run.promise);
    const one = request(app)
      .get("/cases/c1/custody/verify")
      .then((r) => r);
    const two = request(app)
      .get("/cases/c2/custody/verify")
      .then((r) => r);
    await until(() => integrity.mock.calls.length === 2);
    run.resolve([]);
    await Promise.all([one, two]);
    expect(integrity.mock.calls.map((c) => c[0]).sort()).toEqual(["c1", "c2"]);
  });

  it("a failed run fails every joined caller, and the next call starts afresh", async () => {
    const run = deferred<CustodyMismatch[]>();
    const integrity = vi.spyOn(custody, "verifyIntegrity").mockReturnValueOnce(run.promise);
    const settled = trackCaseChecks();
    const first = request(app)
      .get("/cases/c1/custody/verify")
      .then((r) => r);
    const second = request(app)
      .get("/cases/c1/custody/verify")
      .then((r) => r);
    await bothJoined(settled);
    run.reject(new Error("disk went away"));
    const [a, b] = await Promise.all([first, second]);
    expect([a.status, b.status]).toEqual([500, 500]);
    expect(integrity).toHaveBeenCalledTimes(1);
    integrity.mockResolvedValue([]);
    expect((await request(app).get("/cases/c1/custody/verify")).status).toBe(200);
    expect(integrity).toHaveBeenCalledTimes(2);
  });
});
