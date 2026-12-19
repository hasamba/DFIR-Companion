import type { InvestigationState } from "../analysis/stateTypes.js";
import type { AssetGraph } from "../analysis/assetGraph.js";
import type { CustodyRecord } from "../analysis/custody.js";
import type { HostScopeLedger } from "../analysis/hostScope.js";
import type { Hypothesis } from "../analysis/hypothesis.js";
import type { KevCatalog } from "../analysis/kev.js";
import type { LateralPath } from "../analysis/evidenceGraph.js";
import type { ComplianceControl } from "../analysis/complianceControl.js";
import type { CustomerExposureSummary } from "../analysis/customerExposure.js";
import type { NotebookEntry } from "../analysis/notebookStore.js";
import type { PlaybookTask } from "../analysis/playbook.js";
import type { SynthesisCoverage, ModelPerfSnapshot } from "../analysis/synthMeta.js";
import type { HuntReportData } from "../analysis/huntReport.js";
import type { DataLeavingSummary } from "../analysis/dataLeavingTypes.js";
import type { AnalysisRunManifest } from "../analysis/analysisRunTypes.js";
import type { RedactedReportContents } from "../analysis/redactedExport.js";
import type { ReportMeta } from "./reportMeta.js";
import type { ReportTemplate } from "./reportTemplate.js";
import { renderReportContents } from "./reportContents.js";
import { renderDocxReportChecked } from "./docx.js";

// Everything the canonical report is rendered from, loaded once by ReportWriter (#3897). report.md
// (writeAll) and the Word export (docx) both render from this one object, so the two can no longer
// load different inputs — the Word report once said "No custody records were captured" on a case
// that had them, because its path loaded none of these.
export interface ReportInputs {
  meta: ReportMeta;
  exposure?: CustomerExposureSummary;
  notebookEntries?: NotebookEntry[];
  playbookTasks?: PlaybookTask[];
  hypotheses?: Hypothesis[];
  template: ReportTemplate;
  graph: AssetGraph; // with the analyst's asset overrides applied
  kevCatalog?: KevCatalog;
  secondLookLeads: string[];
  coverage: SynthesisCoverage | null;
  lateralPaths: LateralPath[]; // dismissed chains already left out
  modelPerf: ModelPerfSnapshot | null;
  complianceControl: ComplianceControl;
  custody?: CustodyRecord[];
  hostScope: HostScopeLedger | null;
  sourceRuns: AnalysisRunManifest[];
  hunt?: HuntReportData;
  dataLeaving?: DataLeavingSummary;
}

/** report.md, report.html and the CSV/JSON exports, from the loaded inputs. */
export function renderReportContentsFrom(state: InvestigationState, i: ReportInputs): RedactedReportContents {
  return renderReportContents(
    state,
    i.meta,
    i.exposure,
    i.graph,
    i.notebookEntries,
    i.playbookTasks,
    i.template,
    i.kevCatalog,
    i.hypotheses,
    i.secondLookLeads,
    i.coverage,
    i.lateralPaths,
    i.modelPerf,
    i.complianceControl,
    i.custody,
    i.hostScope,
    i.sourceRuns,
    i.hunt,
    i.dataLeaving,
  );
}

/** The Word (.docx) report, from the same loaded inputs as report.md. */
export function renderDocxFrom(
  state: InvestigationState,
  i: ReportInputs,
): ReturnType<typeof renderDocxReportChecked> {
  return renderDocxReportChecked(
    state,
    i.meta,
    i.exposure,
    i.template,
    i.hostScope,
    i.hunt,
    i.dataLeaving,
    i.kevCatalog,
    {
      assetGraph: i.graph,
      notebookEntries: i.notebookEntries,
      playbookTasks: i.playbookTasks,
      hypotheses: i.hypotheses,
      secondLookLeads: i.secondLookLeads,
      coverage: i.coverage,
      lateralPaths: i.lateralPaths,
      modelPerf: i.modelPerf,
      complianceControl: i.complianceControl,
      custody: i.custody,
      analysisRuns: i.sourceRuns,
    },
  );
}
