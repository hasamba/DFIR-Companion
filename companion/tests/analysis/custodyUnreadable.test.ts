import { describe, it, expect, beforeEach, vi } from "vitest";
import request from "supertest";
import { mkdtemp, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { CaseStore } from "../../src/storage/caseStore.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { EvidenceIntegrityMonitor, type IntegritySweep } from "../../src/analysis/custodyIntegrity.js";
import { createApp } from "../../src/server.js";

// #3241: an artifact whose open() fails (EACCES, EIO — a changed ACL, a failing disk) passes the
// path guard and used to make verifyIntegrity throw. Injected here rather than with chmod 000: CI
// runs on Windows and may run as root, and neither enforces it.
const unreadable = vi.hoisted(() => new Set<string>());
vi.mock("../../src/storage/serverPathGuard.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../src/storage/serverPathGuard.js")>();
  return {
    ...actual,
    openServerPath: (path: string, ...rest: unknown[]) =>
      unreadable.has(path)
        ? Promise.reject(Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" }))
        : (actual.openServerPath as (...a: unknown[]) => unknown)(path, ...rest),
  };
});

let cases: CaseStore;
let custody: CustodyStore;
let locked: string;

const sha = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");

async function collect(caseId: string, name: string, text: string): Promise<string> {
  const path = join(cases.importsDir(caseId), name);
  await writeFile(path, text, "utf8");
  await custody.record(caseId, {
    artifactPath: path,
    sha256: sha(text),
    collectedBy: "alice",
    collectedAt: "2026-07-28T10:00:00.000Z",
    source: "WS-A",
    trigger: "import",
    caseId,
  });
  return path;
}

beforeEach(async () => {
  unreadable.clear();
  const root = await mkdtemp(join(tmpdir(), "dfir-custody-unreadable-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await cases.createCase({ caseId: "c2", name: "n", investigator: "i", aiProvider: null });
  custody = new CustodyStore(cases);
  await collect("c1", "fine.csv", "fine\n");
  locked = await collect("c1", "locked.csv", "locked\n");
  unreadable.add(locked);
});

describe("verifyIntegrity with an unreadable artifact (#3241)", () => {
  it("reports it as one unreadable mismatch and still verifies the rest", async () => {
    expect(await custody.verifyIntegrity("c1")).toEqual([
      {
        artifactPath: locked,
        recordedSha256: sha("locked\n"),
        actualSha256: null,
        reason: "unreadable",
        detail: "EACCES",
      },
    ]);
  });

  it("keeps a transfer of it an error, and appends nothing", async () => {
    const before = await readFile(cases.custodyLogPath("c1"), "utf8");
    await expect(
      custody.recordTransfer("c1", { artifactPaths: [locked], transferredBy: "alice", destination: "sift" }),
    ).rejects.toThrow(`cannot record transfer of "${locked}": EACCES`);
    expect(await readFile(cases.custodyLogPath("c1"), "utf8")).toBe(before);
  });

  it("GET /cases/:id/custody/verify answers 200 with the reason instead of a 500", async () => {
    const res = await request(createApp(cases, { custodyStore: custody })).get("/cases/c1/custody/verify");
    expect(res.status).toBe(200);
    expect(res.body.ok).toBe(false);
    expect(res.body.mismatches).toHaveLength(1);
    expect(res.body.mismatches[0]).toMatchObject({
      reason: "unreadable",
      detail: "EACCES",
      actualSha256: null,
    });
  });
});

describe("the integrity sweep is honest about what it checked (#3241)", () => {
  let alerts: IntegritySweep[];
  let monitor: EvidenceIntegrityMonitor;

  beforeEach(() => {
    alerts = [];
    monitor = new EvidenceIntegrityMonitor(
      cases,
      custody,
      { intervalMs: 86_400_000, onOpenThrottleMs: 0 },
      (sweep) => {
        alerts.push(sweep);
      },
    );
  });

  it("lists a case with an unreadable artifact as a problem case", async () => {
    const sweep = await monitor.runSweep();

    expect(sweep.problemCases.map((c) => c.caseId)).toEqual(["c1"]);
    expect(sweep.problemCases[0].mismatches[0]).toMatchObject({ reason: "unreadable" });
    expect(alerts).toHaveLength(1);
  });

  it("does not count a case that could not be verified at all as checked, and alerts on it", async () => {
    unreadable.clear();
    const original = custody.verifyIntegrity.bind(custody);
    vi.spyOn(custody, "verifyIntegrity").mockImplementation(async (caseId: string) => {
      if (caseId === "c2") throw new Error("custody log unreadable");
      return original(caseId);
    });

    const sweep = await monitor.runSweep();

    expect(sweep.casesChecked).toBe(1);
    expect(sweep.unverifiedCases).toEqual([{ caseId: "c2", error: "custody log unreadable" }]);
    expect(alerts).toHaveLength(1);
  });

  it("reports no unverified cases when every case was checked", async () => {
    unreadable.clear();
    const sweep = await monitor.runSweep();
    expect(sweep).toMatchObject({ casesChecked: 2, unverifiedCases: [] });
    expect(alerts).toEqual([]);
  });
});
