import type { InvestigationState } from "../analysis/stateTypes.js";
import { withoutEventAliases } from "../analysis/eventAliases.js";
import { withoutGradePending } from "../analysis/gradeMark.js";
import { withExpandedEventProvenance } from "../analysis/canonicalProvenanceCompact.js";
import { stateEventResolver } from "../analysis/eventAliasLookup.js";
import { resolveHypothesisLinks } from "../analysis/hypothesisLineage.js";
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
import { renderMarkdownReport } from "./markdown.js";
import type { HuntReportData } from "../analysis/huntReport.js";
import type { DataLeavingSummary } from "../analysis/dataLeavingTypes.js";
import { renderHtmlReport } from "./html.js";
import { renderScopeSection } from "./scopeSection.js";
export { countsOnlyContainment } from "./scopeSection.js"; // #3230: the redacted render's ledger
import { taggerRuleSourcesIn, taggerRulesMarkdown, withTaggerRulesHtml } from "./taggerRulesProvenance.js";
import type { AnalysisRunManifest } from "../analysis/analysisRunTypes.js";
import { caseDomains, defangIndicators } from "./defang.js";
import { defaultReportTemplate, type ReportTemplate } from "./reportTemplate.js";
import type { ReportMeta } from "./reportMeta.js";
import { findingsCsv, iocsCsv, timelineCsv, forensicTimelineCsv } from "./csv.js";
import type { RedactedReportContents } from "../analysis/redactedExport.js";
import {
  checkEvidenceSafety,
  dedupeEvidenceSafety,
  evidenceSafetyLines,
  withEvidenceSafetyHtmlBanner,
  withEvidenceSafetyMarkdownBanner,
} from "./evidenceSafety.js";

// Assembly of every report artifact from an already-loaded state, lifted out of reportWriter.ts —
// that file is frozen at its recorded length by the size ratchet, and the rule when the gate fails
// is a new module rather than a raised ceiling (CONTRIBUTING.md). Keeping it as one function also
// preserves what it guarantees: writeAll and the redacted in-memory render produce byte-for-byte
// consistent structure because they call the same code.

// Render every report artifact (as strings) from an already-loaded state + its metadata/graph.
// Shared by writeAll (persists the REAL report) and redactedReportContents (renders an
// anonymized copy in-memory) so both stay byte-for-byte consistent in structure.
export function renderReportContents(
  state: InvestigationState,
  meta: ReportMeta,
  exposure: CustomerExposureSummary | undefined,
  graph: AssetGraph,
  notebookEntries: NotebookEntry[] | undefined,
  playbookTasks: PlaybookTask[] | undefined,
  template: ReportTemplate = defaultReportTemplate(),
  kevCatalog?: KevCatalog,
  hypotheses?: Hypothesis[],
  secondLookLeads?: string[],
  coverage?: SynthesisCoverage | null,
  lateralPaths?: LateralPath[],
  modelPerf?: ModelPerfSnapshot | null,
  complianceControl?: ComplianceControl,
  custody?: CustodyRecord[],
  hostScope?: HostScopeLedger | null,
  analysisRuns: readonly AnalysisRunManifest[] = [], // #2349: which tagger rules graded the imports
  hunt?: HuntReportData, // #2670: the Threat hunt summary's data (composition assembles it)
  dataLeaving?: DataLeavingSummary, // #3235: byte counters added up (composition assembles it)
): RedactedReportContents {
  const taggerRuleSources = taggerRuleSourcesIn(analysisRuns);
  // Each hypothesis link read on the event it lives on today (#1715), as the dashboard reads it.
  const resolve = stateEventResolver(state);
  const linkedHypotheses = hypotheses?.map((h) => resolveHypothesisLinks(h, resolve));
  const scopeSection = hostScope ? `\n\n${renderScopeSection(hostScope)}` : "";
  // Defanged after the scope section is appended — see html.ts for why this sits at the seam.
  const markdown = defangIndicators(
    renderMarkdownReport(
      state,
      meta,
      exposure,
      graph,
      notebookEntries,
      playbookTasks,
      template,
      kevCatalog,
      linkedHypotheses,
      secondLookLeads,
      coverage,
      lateralPaths,
      modelPerf,
      complianceControl,
      custody,
      hunt,
      dataLeaving,
    ) +
      scopeSection +
      taggerRulesMarkdown(taggerRuleSources),
    caseDomains(state),
  );
  const html = withTaggerRulesHtml(
    renderHtmlReport(
      state,
      meta,
      exposure,
      graph,
      notebookEntries,
      playbookTasks,
      template,
      linkedHypotheses,
      custody,
      hostScope,
      hunt,
      dataLeaving,
      kevCatalog,
      secondLookLeads,
      coverage,
      lateralPaths,
      modelPerf,
      complianceControl,
    ),
    taggerRuleSources,
  );
  // The last check at the door (#1006): asked of the finished text, before the warning it may
  // add — the banner names its values defanged, so it can never be what the check finds.
  const evidenceSafety = dedupeEvidenceSafety([
    ...checkEvidenceSafety(state, markdown, { unescaped: false }),
    ...checkEvidenceSafety(state, html),
  ]);
  return {
    markdown: withEvidenceSafetyMarkdownBanner(markdown, evidenceSafety),
    html: withEvidenceSafetyHtmlBanner(html, evidenceSafety),
    evidenceSafety: evidenceSafetyLines(evidenceSafety),
    findingsCsv: findingsCsv(state),
    iocsCsv: iocsCsv(state),
    timelineCsv: timelineCsv(state),
    forensicTimelineCsv: forensicTimelineCsv(state),
    // The correlation lineage (#1715) is server bookkeeping, not a finding of the report. Field
    // provenance is written out in full (#1874): the export reads as it did before storage compacted it.
    // The grade mark is internal too (#2909): a state handed in from outside the filtered load drops it here.
    stateJson: JSON.stringify(
      withExpandedEventProvenance(withoutEventAliases(withoutGradeMarks(state))),
      null,
      2,
    ),
  };
}

function withoutGradeMarks(state: InvestigationState): InvestigationState {
  if (!state.forensicTimeline.some((e) => e.gradePending !== undefined)) return state;
  return { ...state, forensicTimeline: state.forensicTimeline.map(withoutGradePending) };
}
