import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { ReportVersionStore } from "../../src/reports/reportVersionStore.js";
import { ReportWorkflowStore } from "../../src/reports/reportWorkflowStore.js";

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
