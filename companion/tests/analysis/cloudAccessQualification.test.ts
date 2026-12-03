import { describe, it, expect } from "vitest";
import { applyCloudAccessQualification } from "../../src/analysis/cloudAccessQualification.js";
import type { CloudCoverageSummary } from "../../src/analysis/cloudCoverage.js";
import type { InvestigationQuestion } from "../../src/analysis/stateTypes.js";

const NOTE = "Data Access permission unknown: the test could not run.";
const gcp = (accessUnknown?: string[], value = "demo-project"): CloudCoverageSummary["items"][number] => ({
  provider: "gcp",
  scope: { kind: "projects", value },
  uploadId: "collection:x",
  recordCount: 4,
  first: "",
  last: "",
  categories: [],
  ...(accessUnknown ? { accessUnknown } : {}),
});
const summary = (...items: CloudCoverageSummary["items"]): CloudCoverageSummary => ({ items, caveats: [] });
const q = (over: Partial<InvestigationQuestion> = {}): InvestigationQuestion => ({
  id: "q_data_access",
  question: "Was data in the storage buckets accessed?",
  status: "answered",
  answer: "No data access was observed in the audit logs.",
  pointer: "",
  ...over,
});

describe("applyCloudAccessQualification (#3231)", () => {
  it("downgrades a 'no data access observed' answer resting on a permission-unknown GCP collection", () => {
    const [got] = applyCloudAccessQualification([q()], summary(gcp([NOTE])));
    expect(got.status).toBe("partial");
    expect(got.answer).toContain("Not settled — ");
    expect(got.answer).toContain("permission unknown");
  });

  it("is idempotent", () => {
    const once = applyCloudAccessQualification([q()], summary(gcp([NOTE])));
    const twice = applyCloudAccessQualification(once, summary(gcp([NOTE])));
    expect(twice[0].answer).toBe(once[0].answer);
  });

  it("adds its own reason to a question #1588 already made partial", () => {
    const prior = q({
      status: "partial",
      answer: "No data access was observed. Not settled — file-activity evidence was not collected raw.",
    });
    const [got] = applyCloudAccessQualification([prior], summary(gcp([NOTE])));
    expect(got.answer).toContain("file-activity evidence");
    expect(got.answer).toContain("permission unknown");
  });

  it("leaves answers alone when the permission was tested, or the question is not about data access", () => {
    expect(applyCloudAccessQualification([q()], summary(gcp()))[0]).toEqual(q());
    const lateral = q({
      id: "q_lateral",
      question: "Was there lateral movement?",
      answer: "No lateral movement was observed.",
    });
    expect(applyCloudAccessQualification([lateral], summary(gcp([NOTE])))[0]).toEqual(lateral);
  });

  it("leaves a positive answer alone", () => {
    const yes = q({ answer: "Yes — objects were read from the finance bucket." });
    expect(applyCloudAccessQualification([yes], summary(gcp([NOTE])))[0]).toEqual(yes);
  });

  it("does not touch an answer about another provider when the case holds more than GCP", () => {
    const m365 = q({
      question: "Were mailbox items accessed in Microsoft 365?",
      answer: "No mailbox data access was observed in M365.",
    });
    const s = summary(gcp([NOTE]), { ...gcp(), provider: "m365", scope: { kind: "tenant", value: "t1" } });
    expect(applyCloudAccessQualification([m365], s)[0]).toEqual(m365);
  });
});
