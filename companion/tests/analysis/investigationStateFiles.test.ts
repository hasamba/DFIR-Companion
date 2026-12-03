import { describe, it, expect } from "vitest";
import {
  NEVER_SNAPSHOT_STATE_FILES,
  SNAPSHOT_STATE_FILES,
} from "../../src/analysis/investigationStateFiles.js";

describe("SNAPSHOT_STATE_FILES", () => {
  it("includes the host scope decision log so clearances travel with the case", () => {
    expect(SNAPSHOT_STATE_FILES).toContain("host-scope.json");
  });

  it("includes the evidence-attestation ledger so signed attestations travel with the case (#1111)", () => {
    expect(SNAPSHOT_STATE_FILES).toContain("evidence-attestations.json");
  });

  it("never snapshots the analysis-run ledger, so a restore cannot rewind the audit chain (#2143)", () => {
    expect(SNAPSHOT_STATE_FILES.some((name) => name.startsWith("analysis-runs"))).toBe(false);
  });

  it("never snapshots watson-history.jsonl or hunt-fingerprints.json", () => {
    for (const f of NEVER_SNAPSHOT_STATE_FILES) expect(SNAPSHOT_STATE_FILES).not.toContain(f);
  });

  it("never snapshots containment.json, so a restore cannot rewind a recorded containment action (#3230)", () => {
    expect(NEVER_SNAPSHOT_STATE_FILES).toContain("containment.json");
    expect(SNAPSHOT_STATE_FILES).not.toContain("containment.json");
  });

  it("never snapshots hunt-reported-runs.json, so a restore cannot make a reported hunt look un-run (#3309)", () => {
    expect(NEVER_SNAPSHOT_STATE_FILES).toContain("hunt-reported-runs.json");
    expect(SNAPSHOT_STATE_FILES).not.toContain("hunt-reported-runs.json");
  });

  it("lists every file exactly once", () => {
    expect(new Set(SNAPSHOT_STATE_FILES).size).toBe(SNAPSHOT_STATE_FILES.length);
  });
});
