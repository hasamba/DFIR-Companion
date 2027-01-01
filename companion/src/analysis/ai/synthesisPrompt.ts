import { periodMediumCut, periodMediumPromptNote } from "../synthPeriodMedium.js";
import type { FalsePositiveMarker } from "../falsePositive.js";
import type { TrustedRows } from "./synthesisTrust.js";
import type { HostAliasIndex } from "../hostAlias.js";
import {
  estimateTokens,
  remainingBudget,
  fitItemsToBudget,
  halvedRowBudget,
  shownTokens,
} from "../promptBudget.js";
import { withEvidenceRule } from "./evidenceRule.js";
import type { ScopeWindow } from "../scope.js";
import type { CollectionInventory } from "../collectionInventory.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import { promptCandidates, type CollapsedPrompt } from "../synthGroup.js";
import { unsentOperationCount } from "../synthSelectOperation.js";
import { buildSynthesisCoverage, type SynthesisCoverage } from "../synthMeta.js";
import { splitByBusyPeriod, type BusyPeriod } from "../synthBusyPeriod.js";
import type { selectSynthesisEventsAnnotated } from "../synthSelect.js";
import { getSynthesisPrompt } from "./prompts/index.js";
import { yieldToEventLoop } from "../yieldToEventLoop.js";
import type { AiCallContext } from "./aiContext.js";
import {
  assembleUserPrompt,
  buildSynthesisBlocks,
  overheadSourceText,
  type SynthesisBlocks,
  type SynthesisPromptContext,
} from "./synthesisPromptBlocks.js";
import { buildHostSpikeBlock } from "../hostSpikeLeads.js";
import { createTimelineSelection, type TimelineSelection } from "./synthesisPromptEvents.js";
import { isPromoted, promotedLegend, renderNewPromotedBlock } from "./promotedEvidence.js";

/**
 * Synthesis prompt construction and the coverage audit that describes it (#418, split further #453).
 *
 * Split out of `synthesize` because it is a different KIND of work from the rest of that function:
 * everything here is a pure-ish transformation of an already-loaded case into one string, whereas
 * the orchestration around it loads stores, calls a model and writes state. Keeping them together is
 * what made the 695-line version impossible to review — a change to how an event row renders sat 400
 * lines away from the lock that protects the write.
 *
 * #453 then split this file's own 309-line function three ways along the same reasoning: which
 * events get a seat (`synthesisPromptEvents.ts`), what prose surrounds them
 * (`synthesisPromptBlocks.ts`), and — here — the order those two are combined in, which is the only
 * part that needs to know both.
 *
 * The coverage audit (#62) is computed HERE and not by the caller, and that is deliberate: it must
 * describe the prompt that was actually sent. Every omission it reports — out of scope, confirmed
 * legitimate, Info-severity, over the size budget — is a decision made in this file or its two
 * siblings, and a denominator computed anywhere else would eventually stop matching them.
 */

/** Everything the prompt builder consumes. The blocks are loaded by the caller BEFORE the skip-hash. */
export interface SynthesisPromptInput {
  caseId: string;
  /** The correlated state this run is reasoning over (not the raw snapshot). */
  state: InvestigationState;
  scope: ScopeWindow;
  markers: FalsePositiveMarker[];
  /** After the scope filter only — the coverage audit needs it separately from `scopedEvents`. */
  inWindowEvents: ForensicEvent[];
  scopedEvents: ForensicEvent[];
  /** The blocks that are also hashed for skip-if-unchanged, so they are loaded before this runs. */
  observationsBlock: string;
  notebookBlock: string;
  analystHypothesesBlock: string;
  refutedHypothesesBlock: string;
  priorHuntsBlock: string;
  playbookProgressBlock: string;
  incidentTypeBlock: string;
  mainSourceBlock?: string; // #2594
  huntMode?: boolean; // #2670
  /** Canonical host identity for this run (#host-near-duplicate-merge-gate) — resolved once by the
   *  caller and threaded through every render/ranking site so a merged host shows as one machine. */
  aliasIndex?: HostAliasIndex;
  /** Promoted rows no persisted synthesis has shown yet (#1586). NOT part of the skip-hash. */
  newPromotedIds?: ReadonlySet<string>;
  /** What the case holds (#1588). NOT part of the skip-hash — its hunt signature is. */
  collectionInventory?: CollectionInventory;
  /** Rows from an analyst-marked trusted source (#2561) — the prompt marker; hashed by the caller. */
  trusted?: TrustedRows;
  /** #4417: the model refused this prompt as too long — build it again at about half the size. */
  halve?: boolean;
}

/** The prompt, plus what the run record and the second-look sweep need to describe it. */
export interface SynthesisPromptResult {
  userPrompt: string;
  /** The rows the model was shown. A grouped row stands for its whole burst. */
  promptEvents: ForensicEvent[];
  /** Every scoped event the model saw, INCLUDING the members a grouped row represents. */
  representedEvents: ForensicEvent[];
  shownIds: Set<string>;
  selection: ReturnType<typeof selectSynthesisEventsAnnotated>;
  coverage: SynthesisCoverage;
  maxEvents: number;
  omittedInfo: number;
  /** How many new promoted rows this prompt pinned (#1586), for the run's evidence mix. */
  promotedPinned: number;
  /** Grouped row → every event it stood for, so a finding citing it covers the burst (#1702). */
  membersOf: ReadonlyMap<string, readonly string[]>;
}

/** Slack covering the JSON scaffolding around the blocks the overhead estimate counts. */
const OVERHEAD_SLACK_TOKENS = 400;

/**
 * Legend for the "~" context prefix (investigation-guidance #4). Emitted only when at least one
 * context row is present, so it costs nothing on a small case.
 */
const CONTEXT_LEGEND =
  ' Rows prefixed "~" are SUPPORTING CONTEXT (pulled in to explain a nearby anchor), not primary findings — weight them as background.';

/**
 * Trim the timeline so the WHOLE prompt fits the model context, and return the fixed overhead it was
 * measured against — the blocks, the findings echo and the system prompt.
 *
 * Re-selecting (rather than truncating) for the smaller count keeps the events that survive the most
 * important ones; the deterministic high-severity backfill downstream still creates findings for any
 * Critical/High event dropped here, so trimming never loses a severe detection.
 */
function trimTimelineToBudget(
  timeline: TimelineSelection,
  blocks: SynthesisBlocks,
  lastSummary: string,
): number {
  // The promoted block is measured at its largest (every pin shown) — trimming only shrinks it.
  const overhead =
    estimateTokens(getSynthesisPrompt()) +
    estimateTokens(overheadSourceText(blocks, lastSummary)) +
    estimateTokens(renderNewPromotedBlock(timeline.shownNew(), timeline.newLeftOut())) +
    OVERHEAD_SLACK_TOKENS;
  fitRows(timeline, remainingBudget(overhead));
  return overhead;
}

/** Re-select until the rendered rows fit `budget` tokens. */
function fitRows(timeline: TimelineSelection, budget: number): void {
  // Re-measure after each re-selection: fitTo picks a DIFFERENT set of that size (pinned promoted
  // rows first, #1586), so one measurement of the old set does not prove the new one fits.
  for (let pass = 0; pass < MAX_FIT_PASSES; pass++) {
    const fits = fitItemsToBudget(timeline.promptEvents, (e) => timeline.renderEvent(e), budget);
    if (fits >= timeline.promptEvents.length) break;
    timeline.fitTo(fits);
  }
}

/**
 * #4417: cut the prompt that was refused to about half its size, measured on what it WAS, not on the
 * setting: with a large window the refused prompt sat far under the budget. Returns the rows dropped.
 */
function halveRows(timeline: TimelineSelection, overhead: number): number {
  const before = timeline.promptEvents.length;
  const rowTokens = timeline.promptEvents.reduce(
    (sum, e) => sum + estimateTokens(timeline.renderEvent(e)) + 1,
    0,
  );
  fitRows(timeline, halvedRowBudget(overhead, rowTokens));
  return Math.max(0, before - timeline.promptEvents.length);
}

const MAX_FIT_PASSES = 4;

export async function buildSynthesisPrompt(
  ctx: SynthesisPromptContext,
  input: SynthesisPromptInput,
): Promise<SynthesisPromptResult> {
  const {
    caseId,
    state,
    scope,
    markers,
    inWindowEvents,
    scopedEvents,
    aliasIndex,
    newPromotedIds: _n,
    collectionInventory,
    trusted,
    halve,
    ...preloaded
  } = input;
  const { newPromotedIds } = input;
  const timeline = createTimelineSelection(state, scopedEvents, aliasIndex, newPromotedIds, trusted);
  await yieldToEventLoop(); // #2058: selection and the block builders each take seconds on a large case
  const blocks = await buildSynthesisBlocks(ctx, {
    caseId,
    state,
    scope,
    markers,
    scopedEvents,
    preloaded,
    aliasIndex,
    collectionInventory,
  });

  const overhead = trimTimelineToBudget(timeline, blocks, state.lastSummary || "");
  const refusedRows = halve ? halveRows(timeline, overhead) : 0;
  const timelineText = timeline.promptEvents.map((e) => timeline.renderEvent(e)).join("\n");
  // The spike leads were sized before the trim; re-cite them from the rows the trim kept, so no lead
  // points at a row the model cannot read. The re-cited block differs from the measured one by at most
  // one short note per line (HOST_SPIKE_MAX_LINES lines, well under 100 tokens), inside the budget's slack.
  const shownIds = new Set(timeline.promptEvents.map((e) => e.id));
  const finalBlocks = { ...blocks, hostSpikeBlock: buildHostSpikeBlock(scopedEvents, undefined, shownIds) };
  const audit = auditCoverage({
    state,
    inWindowEvents,
    scopedEvents,
    promptEvents: timeline.promptEvents,
    grouping: timeline.grouping,
    omittedInfo: timeline.omittedInfo,
    foldedCopies: timeline.foldedCopies,
    busyPeriod: timeline.busyPeriod,
    signInSeats: timeline.selection.counts.signin,
    priorityWindow: timeline.priorityWindow,
    aliasIndex,
    promptTokensEstimate: overhead + estimateTokens(timelineText),
  });

  const userPrompt = assembleUserPrompt(finalBlocks, {
    timelineText,
    scopedCount: scopedEvents.length,
    truncatedNote: audit.truncatedNote,
    contextLegend:
      (timeline.hasContextRows() ? CONTEXT_LEGEND : "") +
      (timeline.promptEvents.some(isPromoted) ? promotedLegend(timeline.shownNew().length > 0) : ""),
    lastSummary: state.lastSummary || "",
    promotedBlock: renderNewPromotedBlock(timeline.shownNew(), timeline.newLeftOut()),
  });

  // Shown, never used to fit: the whole prompt as sent, at the measured ratio (#4417).
  const coverage: SynthesisCoverage = {
    ...audit.coverage,
    promptTokensEstimate: shownTokens(withEvidenceRule(getSynthesisPrompt()) + userPrompt),
    ...(refusedRows ? { refusedRows } : {}),
  };

  return {
    userPrompt,
    promptEvents: timeline.promptEvents,
    representedEvents: audit.representedEvents,
    shownIds: audit.shownIds,
    selection: timeline.selection,
    coverage,
    maxEvents: timeline.maxEvents,
    omittedInfo: timeline.omittedInfo,
    promotedPinned: timeline.pinnedCount(),
    membersOf: timeline.grouping.memberIdsByRepresentative,
  };
}

export interface CoverageInput {
  state: InvestigationState;
  inWindowEvents: ForensicEvent[];
  scopedEvents: ForensicEvent[];
  promptEvents: ForensicEvent[];
  grouping: CollapsedPrompt;
  omittedInfo: number;
  foldedCopies: number;
  busyPeriod: BusyPeriod | null;
  /** #4041: the period whose unsent Medium rows are counted per host, and the host names to use. */
  priorityWindow?: BusyPeriod | null;
  aliasIndex?: HostAliasIndex;
  /** Reserved seats the final selection gave suspicious sign-ins outside that period (#3733). */
  signInSeats?: number;
  promptTokensEstimate: number;
}

export interface CoverageAudit {
  shownIds: Set<string>;
  representedEvents: ForensicEvent[];
  coverage: SynthesisCoverage;
  truncatedNote: string;
}

/**
 * Coverage audit (#62): what the model actually saw this run vs what was left out and why. Computed
 * once `promptEvents` and the token overhead are final. Of the budget-omitted events, the safety-net
 * backfill downstream still guarantees a finding for any Critical/High, so surface that count too.
 *
 * A grouped row stands for every member of its burst, so all of those events were SEEN by the model —
 * counting only the representative would report the rest as "omitted for the size limit", the
 * opposite of the truth.
 */
export function auditCoverage(i: CoverageInput): CoverageAudit {
  const shownIds = new Set<string>();
  let groupEntries = 0;
  let groupedEvents = 0;
  for (const e of i.promptEvents) {
    shownIds.add(e.id);
    for (const id of i.grouping.memberIdsByRepresentative.get(e.id) ?? []) shownIds.add(id);
    // Only a real burst counts as a grouped entry; a folded export copy (#3708) is not one.
    const group = i.grouping.groupById.get(e.id);
    if (!group) continue;
    groupEntries += 1;
    groupedEvents += group.memberIds.length;
  }
  const omittedHighSeverity = i.scopedEvents.filter(
    (e) => !shownIds.has(e.id) && (e.severity === "Critical" || e.severity === "High"),
  ).length;
  const omitted = i.scopedEvents.length - shownIds.size;
  // #4041: Medium rows of the busiest period the model was not shown, per host.
  const cut = periodMediumCut(i.scopedEvents, i.priorityWindow ?? null, shownIds, i.aliasIndex);
  // #2585: distinct cloud operations with no row shown, counted over the rows that could have had a
  // seat (Info rows are not candidates unless DFIR_SYNTH_INCLUDE_INFO, or when pinned and shown).
  const candidates = new Set(promptCandidates(i.scopedEvents).map((e) => e.id));
  const omittedCloudOperations = unsentOperationCount(
    i.scopedEvents.filter((e) => candidates.has(e.id) || shownIds.has(e.id)),
    shownIds,
  );
  return {
    shownIds,
    representedEvents: i.scopedEvents.filter((e) => shownIds.has(e.id)),
    coverage: buildSynthesisCoverage({
      totalEvents: i.state.forensicTimeline.length,
      inWindow: i.inWindowEvents.length,
      scoped: i.scopedEvents.length,
      considered: shownIds.size,
      groupEntries,
      groupedEvents,
      omittedInfo: i.omittedInfo,
      omittedHighSeverity,
      omittedCloudOperations,
      periodMediumCut: cut,
      foldedCopies: i.foldedCopies,
      // #3708: where the FINAL prompt rows (after the token fit) fell around the busiest period.
      busyPeriod: i.busyPeriod
        ? {
            start: i.busyPeriod.start,
            end: i.busyPeriod.end,
            reason: i.busyPeriod.reason,
            ...splitByBusyPeriod(i.promptEvents, i.busyPeriod),
            signInSeats: i.signInSeats ?? 0,
          }
        : null,
      promptTokensEstimate: i.promptTokensEstimate,
    }),
    truncatedNote:
      omitted > 0
        ? ` — showing ${shownIds.size} of ${i.scopedEvents.length}; ${omitted} event(s) omitted from this prompt but still in the case${periodMediumPromptNote(cut)}`
        : "",
  };
}

// Satisfies the AiCallContext constraint without widening it here — the context this module
// declares is a superset, and TypeScript checks the assignment at every call site.
export type { AiCallContext, SynthesisPromptContext };
