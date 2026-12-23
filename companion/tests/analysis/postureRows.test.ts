import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import {
  buildPostureBlock,
  isSecureScoreCsv,
  postureOnly,
  SECURE_SCORE_ARTIFACT,
} from "../../src/analysis/postureRows.js";
import { stripAiExtractedFrom } from "../../src/analysis/responseSchema.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { withoutCollectionTimeRows } from "../../src/analysis/collectionTimeRows.js";
import { groundAndScoreFindings } from "../../src/analysis/findingGrounding.js";
import type { Finding, ForensicEvent } from "../../src/analysis/stateTypes.js";

const event = (id: string, extra: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: "",
  description: "Modify unsecure Kerberos delegations: At risk (0/5)",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: ["0001_SecureScore.csv"],
  ...extra,
});
const posture = (id: string, extra: Partial<ForensicEvent> = {}): ForensicEvent =>
  event(id, { artifactName: SECURE_SCORE_ARTIFACT, ...extra });
const runCommand = event("e2", {
  description: "Run Command executed: Certify.exe request --template ExampleTemplate",
  timestamp: "2026-01-02T10:00:00Z",
});

const finding = (id: string, relatedEventIds: string[], extra: Partial<Finding> = {}): Finding => ({
  id,
  severity: "High",
  confidence: 80,
  title: "Vulnerable certificate template",
  description: "ExampleTemplate allows enrolment with a chosen subject",
  relatedIocs: [],
  mitreTechniques: [],
  relatedEventIds,
  sourceScreenshots: [],
  firstSeen: "2026-01-02T10:00:00Z",
  lastUpdated: "2026-01-02T10:00:00Z",
  status: "open",
  ...extra,
});

const grade = (findings: Finding[], scopedEvents: ForensicEvent[]): Finding[] =>
  groundAndScoreFindings({ findings, scopedEvents, iocs: [], graphLinkedEventIds: new Set() });

describe("isSecureScoreCsv", () => {
  it("recognises the Secure Score recommendation columns, whatever their spelling", () => {
    expect(
      isSecureScoreCsv(["﻿Title", "Status", "Current Score", "maxScore", "Service", "LastModifiedDateTime"]),
    ).toBe(true);
  });
  it("does not claim an ordinary export", () => {
    expect(isSecureScoreCsv(["TimeGenerated", "Title", "Status", "User"])).toBe(false);
    expect(isSecureScoreCsv(["Title", "CurrentScore", "MaxScore"])).toBe(false);
  });
});

describe("posture-only findings", () => {
  it("lowers a finding whose every cited row is posture to Low, with a reason and a cap mark", () => {
    const [f] = grade([finding("f1", ["e1"])], [posture("e1")]);
    expect(f.severity).toBe("Low");
    expect(f.confidence).toBeLessThanOrEqual(40);
    expect(f.confidenceReason).toMatch(/configuration state/i);
    expect(f).toMatchObject({ severityCap: { from: "High", to: "Low", gates: ["posture-only"] } });
  });
  it("lowers a backfilled finding that carries only the reverse link", () => {
    const [f] = grade([finding("f1", [])], [posture("e1", { relatedFindingIds: ["f1"] })]);
    expect(f.severity).toBe("Low");
  });
  it("leaves a finding that also cites the activity", () => {
    const [f] = grade([finding("f1", ["e1", "e2"])], [posture("e1"), runCommand]);
    expect(f.severity).toBe("High");
  });
  it("never raises", () => {
    const [f] = grade([finding("f1", ["e1"], { severity: "Info" })], [posture("e1")]);
    expect(f.severity).toBe("Info");
  });
  it("needs at least one row", () => {
    expect(postureOnly([])).toBe(false);
  });
});

describe("marker ownership and prompt block", () => {
  it("strips a marker a model response claims", () => {
    const out = stripAiExtractedFrom({
      iocs: [],
      forensicEvents: [posture("e1"), event("e3", { artifactName: "Windows.NTFS.MFT" })],
    } as never);
    expect(out.forensicEvents?.[0].artifactName).toBeUndefined();
    expect(out.forensicEvents?.[1].artifactName).toBe("Windows.NTFS.MFT");
  });
  it("names the posture rows, and is empty without any", () => {
    expect(buildPostureBlock([runCommand])).toBe("");
    const block = buildPostureBlock([posture("e1"), runCommand]);
    expect(block).toContain("e1");
    expect(block).not.toContain("e2");
    expect(block).toMatch(/not activity/i);
  });
});

const CSV =
  "Title,Status,CurrentScore,MaxScore,Service,LastModifiedDateTime\n" +
  "Modify unsecure Kerberos delegations,At risk,0,5,AD,\n";
const delta = JSON.stringify({
  findings: [
    {
      id: "f-import",
      severity: "High",
      title: "Unsafe delegation",
      description: "Unsafe delegation",
      relatedIocs: [],
      mitreTechniques: [],
      status: "open",
    },
  ],
  iocs: [],
  forensicEvents: [
    {
      id: "e1",
      timestamp: "",
      description: "Modify unsecure Kerberos delegations: At risk (0/5)",
      severity: "High",
    },
  ],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "ok",
});

async function importCsv(csv: string) {
  const caseStore = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-posture-")));
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(caseStore);
  const pipeline = new AnalysisPipeline({
    provider: { name: "stub", model: "m", analyze: async () => ({ rawText: delta }) },
    stateStore,
    backoffMs: 0,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  await pipeline.analyzeCsv("c1", csv, {
    label: "0001_SecureScore.csv",
    idPrefix: "m1",
    importedAt: "2026-01-02T10:00:00Z",
  });
  return stateStore.load("c1");
}

describe("Secure Score CSV import, saved and re-read, then graded", () => {
  it("marks the rows, keeps no import-time finding, and floors a finding that cites only them", async () => {
    const state = await importCsv(CSV);
    expect(state.findings).toEqual([]);
    expect(state.forensicTimeline.map((e) => e.artifactName)).toEqual([SECURE_SCORE_ARTIFACT]);
    const rowId = state.forensicTimeline[0].id;
    const [f] = grade([finding("f1", [rowId])], state.forensicTimeline);
    expect(f.severity).toBe("Low");
  });

  it("leaves an ordinary CSV as before", async () => {
    const state = await importCsv("Timestamp,Title,Status\n2026-01-02T10:00:00Z,logon,failed\n");
    expect(state.findings.map((f) => f.severity)).toEqual(["High"]);
    expect(state.forensicTimeline[0].artifactName).toBeUndefined();
  });
});

describe("the marker and the row's date", () => {
  it("survives a later model reply that restates the row under another artifact name", async () => {
    const state = await importCsv(CSV);
    const row = state.forensicTimeline[0];
    const next = mergeDelta(
      state,
      {
        findings: [],
        iocs: [],
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
        summary: "",
        forensicEvents: [{ ...row, artifactName: "Other" }],
      } as never,
      { windowSequence: 1, timestamp: "2026-01-03T00:00:00Z", sourceScreenshots: [] },
    );
    expect(next.forensicTimeline.map((e) => e.artifactName)).toEqual([SECURE_SCORE_ARTIFACT]);
  });
  it("keeps a dated recommendation out of the activity-time calculations", () => {
    const rows = [posture("e1", { timestamp: "2025-06-01T00:00:00Z" }), runCommand];
    expect(withoutCollectionTimeRows(rows).map((e) => e.id)).toEqual(["e2"]);
  });
});
