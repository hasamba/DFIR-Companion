import { describe, it, expect, beforeEach } from "vitest";
import JSZip from "jszip";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { renderDocxReportChecked } from "../../src/reports/docx.js";
import { renderReportContents } from "../../src/reports/reportContents.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { defaultReportTemplate } from "../../src/reports/reportTemplate.js";
import { emptyState, type Finding, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { buildAssetGraph } from "../../src/analysis/assetGraph.js";
import {
  applyAssetOverrides,
  emptyOverrides,
  AssetOverridesStore,
} from "../../src/analysis/assetOverrides.js";
import { hypothesisSchema } from "../../src/analysis/hypothesis.js";
import { playbookTaskSchema } from "../../src/analysis/playbook.js";
import type { NotebookEntry } from "../../src/analysis/notebookStore.js";
import { NotebookStore } from "../../src/analysis/notebookStore.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { ComplianceControlStore } from "../../src/analysis/complianceControl.js";
import { CustodyStore, type CustodyRecord } from "../../src/analysis/custody.js";
import type { AnalysisRunManifest } from "../../src/analysis/analysisRunTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";

// #3897: the Word report must carry the same canonical report as report.md. It used to pass
// `undefined` for the custody, notebook, hypotheses, playbook (and more) inputs, so a case with
// custody records got a .docx saying "No custody records were captured for this case."

async function documentXml(buf: Buffer): Promise<string> {
  const zip = await JSZip.loadAsync(buf);
  return zip.file("word/document.xml")!.async("text");
}

async function docxText(buf: Buffer): Promise<string> {
  return (await documentXml(buf)).replace(/<[^>]+>/g, "");
}

// A compliance framework heading is its own bold run (`**GDPR**`), apart from the dataset line
// that names every bundled framework.
function frameworkHeading(xml: string, name: string): boolean {
  return new RegExp(`<w:t[^>]*>${name}</w:t>`).test(xml);
}

const NOW = "2026-05-28T10:00:00.000Z";

function finding(): Finding {
  return {
    id: "f1",
    severity: "High",
    title: "Ransomware deployed",
    description: "Files encrypted on WS01",
    relatedIocs: [],
    sourceScreenshots: [],
    mitreTechniques: ["T1486"],
    firstSeen: NOW,
    lastUpdated: NOW,
    status: "confirmed",
  };
}

function caseState(caseId = "c1"): InvestigationState {
  const state = emptyState(caseId);
  state.findings.push(finding());
  state.forensicTimeline.push({
    id: "e1",
    timestamp: NOW,
    description: "Encryptor launched",
    severity: "High",
    asset: "WS01",
    mitreTechniques: [],
    relatedFindingIds: ["f1"],
    sourceScreenshots: [],
  });
  return state;
}

const notebook: NotebookEntry[] = [{ id: "n1", timestamp: NOW, text: "NOTEBOOKMARK1 entry", type: "note" }];
const playbook = [
  playbookTaskSchema.parse({ id: "p1", title: "PLAYBOOKMARK1 task", createdAt: NOW, updatedAt: NOW }),
];
const hypotheses = [
  hypothesisSchema.parse({
    id: "h1",
    title: "HYPOMARK1 hypothesis",
    description: "",
    expectedOutcome: "",
    status: "open",
    relatedTechniques: [],
    relatedEventIds: [],
    relatedIocIds: [],
    createdAt: NOW,
    updatedAt: NOW,
  }),
];
const custody = [
  {
    artifactPath: "/evidence/CUSTODYMARK1.evtx",
    sha256: "a".repeat(64),
    collectedBy: "analyst",
    collectedAt: NOW,
    source: "WS01",
    trigger: "import",
    caseId: "c1",
    event: "received",
  },
] as CustodyRecord[];
const runs = [
  { configuration: { parameters: { rulePack: "RULEMARK1 pack" } } },
] as unknown as AnalysisRunManifest[];

describe("the .docx carries what report.md carries (#3897)", () => {
  it("renders custody, notebook, playbook, hypotheses, leads, asset renames and tagger rules", async () => {
    const state = caseState();
    const base = buildAssetGraph(state);
    const host = base.assets.find((a) => a.compromised)!;
    const graph = applyAssetOverrides(base, { ...emptyOverrides(), renames: { [host.id]: "ASSETMARK1" } });
    const leads = ["LEADMARK1 collect the prefetch"];
    const template = defaultReportTemplate();
    const md = renderReportContents(
      state,
      emptyReportMeta(),
      undefined,
      graph,
      notebook,
      playbook,
      template,
      undefined,
      hypotheses,
      leads,
      null,
      [],
      null,
      { frameworks: ["GDPR"] },
      custody,
      null,
      runs,
    ).markdown;
    const { buffer } = await renderDocxReportChecked(
      state,
      emptyReportMeta(),
      undefined,
      template,
      null,
      undefined,
      undefined,
      undefined,
      {
        assetGraph: graph,
        notebookEntries: notebook,
        playbookTasks: playbook,
        hypotheses,
        secondLookLeads: leads,
        coverage: null,
        lateralPaths: [],
        modelPerf: null,
        complianceControl: { frameworks: ["GDPR"] },
        custody,
        analysisRuns: runs,
      },
    );
    const text = await docxText(buffer);
    const xml = await documentXml(buffer);
    for (const marker of [
      "NOTEBOOKMARK1",
      "PLAYBOOKMARK1",
      "HYPOMARK1",
      "CUSTODYMARK1",
      "LEADMARK1",
      "ASSETMARK1",
      "RULEMARK1",
    ]) {
      expect(md, marker).toContain(marker);
      expect(text, marker).toContain(marker);
    }
    expect(text).not.toContain("No custody records were captured");
    expect(text).toContain("1 artifact(s) under custody");
    // The compliance framework filter reaches the Word report too.
    expect(md).toContain("**GDPR**");
    expect(md).not.toContain("**PCI-DSS**");
    expect(frameworkHeading(xml, "GDPR")).toBe(true);
    expect(frameworkHeading(xml, "PCI-DSS")).toBe(false);
  });
});

describe("ReportWriter.docx loads the same inputs as writeAll (#3897)", () => {
  let cases: CaseStore;
  let writer: ReportWriter;

  beforeEach(async () => {
    cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-docxparity-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    await stateStore.save(caseState());
    const custodyStore = new CustodyStore(cases);
    const artifactPath = join(cases.importsDir("c1"), "CUSTODYMARK1.evtx");
    await writeFile(artifactPath, "x", "utf8");
    await custodyStore.record("c1", {
      artifactPath,
      sha256: "a".repeat(64),
      collectedBy: "analyst",
      collectedAt: NOW,
      source: "WS01",
      trigger: "import",
      caseId: "c1",
    });
    const notebookStore = new NotebookStore(cases);
    await notebookStore.add("c1", { text: "NOTEBOOKMARK1 entry", type: "note" });
    const playbookStore = new PlaybookStore(cases);
    await playbookStore.add("c1", { title: "PLAYBOOKMARK1 task" });
    const hypothesisStore = new HypothesisStore(cases);
    await hypothesisStore.add("c1", { title: "HYPOMARK1 hypothesis" });
    const complianceControl = new ComplianceControlStore(cases);
    await complianceControl.set("c1", { frameworks: ["GDPR"] });
    const assetOverrides = new AssetOverridesStore(cases);
    const host = buildAssetGraph(caseState()).assets.find((a) => a.compromised)!;
    await assetOverrides.rename("c1", host.id, "ASSETMARK1");
    writer = new ReportWriter(cases, stateStore, {
      custodyStore,
      notebook: notebookStore,
      playbook: playbookStore,
      hypothesisStore,
      complianceControl,
      assetOverrides,
    });
  });

  it("puts the case's custody, notebook, playbook, hypotheses and asset renames in the Word report", async () => {
    const { buffer } = await writer.docx("c1");
    const text = await docxText(buffer);
    for (const marker of ["NOTEBOOKMARK1", "PLAYBOOKMARK1", "HYPOMARK1", "CUSTODYMARK1", "ASSETMARK1"]) {
      expect(text, marker).toContain(marker);
    }
    expect(text).not.toContain("No custody records were captured");
    expect(text).toContain("1 artifact(s) under custody");
    const xml = await documentXml(buffer);
    expect(frameworkHeading(xml, "GDPR")).toBe(true);
    expect(frameworkHeading(xml, "PCI-DSS")).toBe(false);
  });
});
