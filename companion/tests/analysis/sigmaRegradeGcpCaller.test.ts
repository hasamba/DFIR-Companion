import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { planSigmaRegrade, type StoredRow } from "../../src/analysis/sigmaRegrade.js";
import { reparseForRegrade, sigmaRuleMitreIndex } from "../../src/analysis/sigmaRegradeSources.js";

const FILE = "0001_gcp-audit.json";
const { set: setOn } = loadBundledSigmaRuleSet();

// #4258 — a stored row can hold the calls of several identities that the old text did not tell apart, so
// the new text of one of them must not replace it.
describe("Re-grade leaves an older Google Cloud row that did not name its caller (#4258)", () => {
  const REPO =
    "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/example-ci/subject/repo:example-org/app-a";
  const SA = "deployer@project.example.iam.gserviceaccount.com";
  const rec = (i: number, authenticationInfo: Record<string, unknown>) => ({
    timestamp: `2026-03-01T10:00:0${i}Z`,
    insertId: `g-${i}`,
    logName: "projects/example-project/logs/cloudaudit.googleapis.com%2Factivity",
    protoPayload: {
      methodName: "google.iam.admin.v1.DisableServiceAccount",
      serviceName: "iam.googleapis.com",
      resourceName: "projects/-/serviceAccounts/123456789012345678901",
      authenticationInfo,
      requestMetadata: { callerIp: "198.51.100.7" },
    },
  });
  const text = JSON.stringify([
    rec(1, { principalEmail: "alice@example.com" }),
    rec(2, { principalSubject: REPO }),
    rec(3, { principalEmail: SA, serviceAccountDelegationInfo: [{ principalSubject: REPO }] }),
  ]);
  const HEAD = "GCP DisableServiceAccount (iam)";
  const ON = "from 198.51.100.7 on serviceAccounts/123456789012345678901";
  /** The texts the importer wrote before the caller and the chain had their own place in the row. */
  const OLD = [
    `${HEAD} by alice@example.com ${ON}`,
    `${HEAD} ${ON} — subject ${REPO} (a federated principal)`,
    `${HEAD} by ${SA} ${ON} — service account (home project example-project, an id); delegation authority recorded as: ${REPO.slice(0, 119)}…`,
  ];

  it("counts it as not matched and does not change it; a row by e-mail is re-graded", () => {
    const snap = createSigmaImportGrader(setOn, { minLevel: () => "medium" }).snapshot()!;
    const parsed = parseCloudActivity(text, { aggregate: false }).events.slice(0, 3);
    expect(parsed[0].description).toBe(OLD[0]);
    const rows = new Map<string, StoredRow>(
      parsed.map((e, i) => {
        const id = `g${i + 1}`;
        return [
          id,
          { forensic: { ...e, description: OLD[i], id, relatedFindingIds: [], sourceScreenshots: [FILE] } },
        ];
      }),
    );
    const reparsed = reparseForRegrade("gcp-audit", text, snap);
    const p = planSigmaRegrade({
      files: [{ file: FILE, importer: "gcp-audit", rows, reparsed }],
      token: snap.token,
      gate: "Low",
      ruleMitre: sigmaRuleMitreIndex(setOn),
    });
    expect(p.rows.map((r) => r.id)).toEqual(["g1"]);
    expect(p.unmatched.map((u) => [u.id, u.reason])).toEqual([
      ["g2", "text-differs"],
      ["g3", "text-differs"],
    ]);
  });
});
