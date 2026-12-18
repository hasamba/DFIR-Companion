import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { ReportVersionStore } from "../../src/reports/reportVersionStore.js";
import { ReportWorkflowStore } from "../../src/reports/reportWorkflowStore.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import type { AnalysisRunManifest } from "../../src/analysis/analysisRunTypes.js";

// #3780: every workflow action must refuse a report version that does not exist (never created,
// or pruned) and write nothing, as submit, annotations, resolve and release already do.

const investigator = { id: "investigator-1", displayName: "Investigator One", kind: "local" as const };
const reviewer = { id: "reviewer-1", displayName: "Reviewer One", kind: "oidc" as const };

let cases: CaseStore;
let versions: ReportVersionStore;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-rv-exist-"));
  cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  versions = new ReportVersionStore(cases);
});

const workflowFile = (id: string) => join(cases.stateDir("c1"), "report-workflows", `${id}.json`);

async function exists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

describe("ReportVersionStore workflow actions on a missing version (#3780)", () => {
  it("self-approve rejects an unknown version id and writes no workflow file", async () => {
    await expect(versions.selfApprove("c1", "ghostver1", investigator, "n")).rejects.toThrow(
      "report version not found",
    );
    expect(await exists(workflowFile("ghostver1"))).toBe(false);
  });

  it("approve and request-changes reject a pruned version left in peer review", async () => {
    // A workflow file left behind at peer-review for a version whose record is gone (pruned).
    await new ReportWorkflowStore(cases).submit("c1", "prunedv1", investigator, reviewer);
    const before = await readFile(workflowFile("prunedv1"), "utf8");

    await expect(versions.approve("c1", "prunedv1", reviewer, "ok")).rejects.toThrow(
      "report version not found",
    );
    await expect(versions.requestReportChanges("c1", "prunedv1", reviewer, "fix it")).rejects.toThrow(
      "report version not found",
    );
    expect(await readFile(workflowFile("prunedv1"), "utf8")).toBe(before);
  });
});

// #3805: pruning a version past DFIR_REPORT_VERSION_MAX also removes its review-workflow file.
const snap = (markdown: string) =>
  versions.snapshot("c1", {
    markdown,
    meta: emptyReportMeta(),
    state: { findings: [], iocs: [], forensicTimeline: [] },
    analysisRunIds: ["run-1"],
  });

function analysisRun(): AnalysisRunManifest {
  return {
    id: "run-1",
    caseId: "c1",
    schemaVersion: 1,
    sequence: 1,
    kind: "report",
    status: "completed",
    parentRunId: null,
    startedAt: "2026-07-31T00:00:00.000Z",
    finishedAt: "2026-07-31T00:00:01.000Z",
    durationMs: 1000,
    versions: { application: "test" },
    input: { artifacts: [], eventIds: [], entityIds: [] },
    execution: { retries: 0, warnings: [] },
    output: { entityIds: [], hashes: [], claims: [] },
    previousManifestHash: null,
    manifestHash: "a".repeat(64),
  };
}

async function withVersionCap(cap: string, fn: () => Promise<void>): Promise<void> {
  const prev = process.env.DFIR_REPORT_VERSION_MAX;
  process.env.DFIR_REPORT_VERSION_MAX = cap;
  try {
    await fn();
  } finally {
    if (prev === undefined) delete process.env.DFIR_REPORT_VERSION_MAX;
    else process.env.DFIR_REPORT_VERSION_MAX = prev;
  }
}

describe("ReportVersionStore prune removes the pruned version's workflow file (#3805)", () => {
  it("deletes report-workflows/<id>.json when a reviewed version is pruned", async () => {
    await withVersionCap("1", async () => {
      const v1 = await snap("# 1");
      await versions.submitForReview("c1", v1.id, investigator, reviewer);
      expect(await exists(workflowFile(v1.id))).toBe(true);

      const v2 = await snap("# 2");

      expect(await versions.get("c1", v1.id)).toBeNull();
      expect(await exists(workflowFile(v1.id))).toBe(false);
      expect(await versions.get("c1", v2.id)).not.toBeNull();
    });
  });

  it("keeps the workflow file of a released version, which is never pruned", async () => {
    await withVersionCap("1", async () => {
      const v1 = await snap("# 1");
      await versions.selfApprove("c1", v1.id, investigator, "checked");
      await versions.release("c1", v1.id, {
        actor: investigator,
        analysisRuns: [analysisRun()],
        analysisIntegrity: { ok: true, manifests: 1, problems: [], foreignManifests: 0 },
        custody: { head: { records: 0, headSeq: null, headHash: "" }, chainBreaks: [], mismatches: [] },
      });

      await snap("# 2");

      expect(await versions.get("c1", v1.id)).not.toBeNull();
      expect(await exists(workflowFile(v1.id))).toBe(true);
    });
  });
});
