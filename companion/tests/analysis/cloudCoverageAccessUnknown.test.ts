// #3231: a GCP collection whose Data Access permission test could not run reads "permission unknown"
// in Cloud Coverage — also when the page returned no entries, and still after later pages fold in.
import { describe, it, expect } from "vitest";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import {
  CloudCoverageStore,
  renderCloudCoverage,
  summarizeCloudCoverage,
  type CloudCoverageDraft,
} from "../../src/analysis/cloudCoverage.js";
import { foldCollectionRecords, persistCloudImportFolds } from "../../src/analysis/cloudCoverageFold.js";

const UNKNOWN = { scope: "demo-project", note: "Data Access permission unknown: the test could not run." };
const gcpPage = (over: Partial<CloudCoverageDraft> = {}): CloudCoverageDraft => ({
  provider: "gcp",
  scope: { kind: "projects", value: "demo-project" },
  uploadId: "",
  recordCount: 3,
  first: "2026-11-02T08:00:00.000Z",
  last: "2026-11-02T09:00:00.000Z",
  categories: [{ name: "activity", count: 3 }],
  ...over,
});

describe("permission unknown in Cloud Coverage (#3231)", () => {
  it("a zero-entry page with an untestable permission still leaves a row that says so", () => {
    const rows = foldCollectionRecords([], "collection:x", [], "2026-11-02T10:00:00.000Z", UNKNOWN);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ provider: "gcp", recordCount: 0, accessUnknown: [UNKNOWN.note] });
    const summary = summarizeCloudCoverage(rows);
    expect(summary.items[0].accessUnknown).toEqual([UNKNOWN.note]);
    expect(renderCloudCoverage(summary, 5)).toContain("Permission unknown: Data Access permission unknown");
  });

  it("the note survives a later page that carries none", () => {
    const first = foldCollectionRecords([], "collection:x", [gcpPage()], "2026-11-02T10:00:00.000Z", UNKNOWN);
    const second = foldCollectionRecords(first, "collection:x", [gcpPage()], "2026-11-02T11:00:00.000Z");
    expect(second[0]).toMatchObject({ recordCount: 6, accessUnknown: [UNKNOWN.note] });
  });

  it("a granted collection carries no note", () => {
    const rows = foldCollectionRecords([], "collection:x", [gcpPage()], "2026-11-02T10:00:00.000Z");
    expect(rows[0].accessUnknown).toBeUndefined();
  });

  it("is persisted through the streamed import's fold, even with no coverage draft", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-au-"));
    const cases = new CaseStore(root);
    await mkdir(cases.stateDir("c1"), { recursive: true });
    const store = new CloudCoverageStore(cases);
    await persistCloudImportFolds(store, "c1", [], undefined, {
      coverageGroup: "collection:x",
      coverageAccessUnknown: UNKNOWN,
    });
    const rows = await store.load("c1");
    expect(rows).toHaveLength(1);
    expect(rows[0].accessUnknown).toEqual([UNKNOWN.note]);
  });
});
