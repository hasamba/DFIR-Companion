import type { InvestigationState } from "../analysis/stateTypes.js";
import { withoutGradePending } from "../analysis/gradeMark.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { ClockSkewStore } from "../analysis/clockSkewStore.js";
import { NO_SCOPE, type ScopeStore } from "../analysis/scope.js";
import type { FalsePositiveStore } from "../analysis/falsePositive.js";
import { projectAlignment } from "../analysis/clockSkew.js";
import {
  loadDistinctBareHosts,
  type HostDuplicateDismissalStore,
} from "../analysis/hostDuplicateDismissals.js";
import { projectScope } from "../analysis/scopeProject.js";
import { applyFalsePositive, filterFalsePositiveEvents } from "../analysis/falsePositive.js";
import { withEventTechniques } from "../analysis/eventTechniques.js";
import { withoutRejectedTechniques } from "../analysis/rejectedTechniques.js";
import { withFindingTextTechniques } from "../analysis/findingTextTechniques.js";
import { pruneSessionCommands } from "../analysis/ai/sessionCommandNotes.js";
import { FindingOutcomeStore, withAnalystOutcomes } from "../analysis/findingOutcome.js";
import { RemediationStore } from "../analysis/remediationBoundary.js";
import { ServedLocationStore } from "../analysis/servedLocation.js";
import { SensitiveLocationStore } from "../analysis/sensitiveLocation.js";
import { IocAttributionStore } from "../analysis/iocAttributionStore.js";
import { withIocAttribution } from "../analysis/iocAttribution.js";
import { CloudWeaknessStore } from "../analysis/cloudWeaknessStore.js";
import { summarizeWeaknesses } from "../analysis/awsAccountWeaknessSummary.js";

// The one state projection every report artifact reads — markdown, HTML, docx, the CSV and
// Timesketch exports, the evidence graph, the lateral-movement paths. It was a private method on
// ReportWriter until that file reached its size ledger; it lives here now so the projection has a
// name and a home, and so the analyst-set attack outcome (#930 item 8) could join it without the
// report writer growing.
//
// Everything here is a PROJECTION: nothing is written back to the case.

export interface FilteredStateSources {
  state: Pick<StateStore, "load">; // #3548: a shared, read-only reader may stand in (filteredStateCache.ts)
  cases: CaseStore;
  clockSkew?: ClockSkewStore;
  scope?: ScopeStore;
  falsePositives?: FalsePositiveStore;
  dismissals?: Pick<HostDuplicateDismissalStore, "load">; // keeps two names' clocks apart (#3250)
}

/**
 * #2057: every side file (under the case's state/ folder) the projection below reads. The report-lite
 * cache (reportLiteCache.ts) keys on them, so ANY NEW SIDE INPUT MUST BE ADDED HERE, or a cached
 * report would survive an edit to it. tests/reports/reportLiteCache.test.ts scans this file to enforce it.
 */
export const FILTERED_STATE_SIDE_FILES: readonly string[] = [
  "clock-skew.json",
  "host-duplicate-dismissals.json", // #3250: alignment keys a dismissed bare name apart
  "scope.json",
  "false-positive.json",
  "legitimate.json", // the pre-rename false-positive file, still read when it is the only one
  "finding-outcome.json",
  "remediation-boundaries.json",
  "served-locations.json",
  "sensitive-locations.json",
  "ioc-attribution.json",
  "cloud-weaknesses.json", // #2560 AWS account weaknesses (cloudWeaknessStore.ts)
];

/**
 * `slim` (#2057) reads the forensic rows without their canonical provenance blocks (fieldProvenance,
 * fieldProvenanceDefaults, evidence): about half the bytes of a whole-case load. Only for a surface
 * that renders none of them — timeline gaps, the swimlane, the IOC blocklist, STIX and the interactive
 * report, each pinned by tests/reports/filteredStateLite.test.ts. Everything else keeps the full rows.
 * ReportWriter keeps the slim result of the viewed case until any input changes (reportLiteCache.ts).
 */
export async function loadFilteredState(
  src: FilteredStateSources,
  caseId: string,
  opts: { slim?: boolean } = {},
): Promise<InvestigationState> {
  const loaded = opts.slim
    ? await src.state.load(caseId, { slimCanonical: true })
    : await src.state.load(caseId);
  // Clock-skew alignment (#228) applies FIRST, so every consumer reasons over one time axis. Each
  // shifted event keeps its recorded time in `originalTimestamp`. Scope filtering follows, so an
  // alignment that moves an event across the investigation window is honoured by the window too.
  const skew = src.clockSkew ? await src.clockSkew.load(caseId) : undefined;
  const distinctBareHosts = skew?.alignEnabled
    ? await loadDistinctBareHosts(src.dismissals, caseId)
    : undefined;
  const timeline = projectAlignment(skew, loaded.forensicTimeline, { distinctBareHosts });
  const aligned = { ...loaded, forensicTimeline: timeline };
  const scoped = projectScope(aligned, src.scope ? await src.scope.load(caseId) : NO_SCOPE);
  const markers = src.falsePositives ? await src.falsePositives.load(caseId) : [];
  // #2909: the grade mark is internal bookkeeping (analysis/gradeMark.ts), never part of a report.
  const kept = filterFalsePositiveEvents(scoped.forensicTimeline, markers).map(withoutGradePending);
  // The analyst's attack-outcome statements are a side file, never part of the saved state (a
  // re-synthesis would wipe them). Applied here so every report surface attributes a blocked or
  // executed attack the way the analyst said, over whatever the machine derived.
  const outcomes = await new FindingOutcomeStore(src.cases).load(caseId);
  // The remediation boundaries (#969) are a side file too; projected here so the report section
  // can render the analyst's recorded status beside the receipt it names. Stale marks are judged
  // against the forensic store only — the super-timeline is not read on this path.
  const boundaries = await new RemediationStore(src.cases).load(caseId);
  const remediationBoundaries = boundaries.map((b) => ({
    ...b,
    receipts: b.receipts.map((r) => ({
      ...r,
      stale:
        r.highWater.forensic.rows !== loaded.forensicTimeline.length ||
        r.highWater.forensic.updatedAt !== (loaded.updatedAt ?? ""),
    })),
  }));
  const servedLocations = await new ServedLocationStore(src.cases).load(caseId);
  const sensitiveLocations = await new SensitiveLocationStore(src.cases).load(caseId);
  // The analyst's IOC labels (#2543) are a side file too: stamped onto the report's IOCs here, so
  // the report tables and the block-list read them; the saved state never carries them.
  const labels = await new IocAttributionStore(src.cases).load(caseId);
  // The AWS account weaknesses (#2560): case-wide, from the CloudTrail parse; never saved with the state.
  const weaknesses = await new CloudWeaknessStore(src.cases).load(caseId);
  const withOutcomes = withAnalystOutcomes(
    {
      ...scoped,
      iocs: withIocAttribution(scoped.iocs, labels),
      forensicTimeline: kept,
      ...(boundaries.length ? { remediationBoundaries } : {}),
      ...(servedLocations.length ? { servedLocations } : {}),
      ...(sensitiveLocations.length ? { sensitiveLocations } : {}),
      ...(weaknesses ? { cloudWeaknesses: summarizeWeaknesses(weaknesses) } : {}),
    },
    outcomes,
  );
  // MITRE completed LAST, from the events that survived both filters — see eventTechniques.ts (#893).
  // A session-command note (#1594) shows only while its row survived scope and the FP filter.
  // The techniques each surviving finding's own text names are added next (#1873).
  // The analyst's technique removals (#1742) are hidden last, after the table is completed from tags.
  return withoutRejectedTechniques(
    withFindingTextTechniques(
      pruneSessionCommands(withEventTechniques(applyFalsePositive(withOutcomes, markers))),
    ),
  );
}
