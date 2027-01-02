import { promptLine } from "../promptLine.js";
import { projectScope } from "../scopeProject.js";
import { renderCollectionInventory, type CollectionInventory } from "../collectionInventory.js";
import { caseBeacons } from "../beaconDetect.js";
import { buildAttackPhases } from "../burstDetect.js";
import {
  COLLECT_WINDOW_RULE,
  detectSatisfiedCollections,
  buildSatisfiedCollectionsBlock,
} from "../collectSatisfaction.js";
import {
  applyFalsePositive,
  buildFalsePositiveContext,
  buildAuthorizedContextBlock,
  type FalsePositiveMarker,
} from "../falsePositive.js";
import { falsePositiveCover } from "../falsePositiveCover.js";
import { buildEmulationAgentBlock } from "../emulationAgentContext.js";
import { buildEntryCandidatesBlock } from "../initialAccessCandidates.js";
import { corroborationLabel } from "../findingGrounding.js";
import { textMentionsFindingId } from "../fpCascade.js";
import { buildGraphContext, DEFAULT_MAX_GRAPH_EDGES } from "../graphContext.js";
import type { HostAliasIndex } from "../hostAlias.js";
import type { LearnedPatternStore } from "../learnedPatternStore.js";
import { loadDistinctBareHosts, type HostDuplicateDismissalStore } from "../hostDuplicateDismissals.js";
import { buildLearnedPatternsBlock } from "../learnedPatterns.js";
import { buildHostSpikeBlock } from "../hostSpikeLeads.js";
import { buildPostureBlock } from "../postureRows.js";
import { buildEntraRiskBlock } from "../entraRisk.js";
import { hasScope, type ScopeWindow } from "../scope.js";
import { SEVERITY_RANK, type Finding, type ForensicEvent, type InvestigationState } from "../stateTypes.js";
import { buildBeaconDigest, buildAttackPhaseDigest } from "../synthEvidence.js";
import { buildSynthesisContext } from "../synthSelect.js";
import { buildCurrentKeyQuestionsBlock } from "./currentKeyQuestionsBlock.js";
import { buildWatsonFindingsBlock } from "./watsonFindingsBlock.js";
import { isWatsonItem } from "../timeline/watsonItems.js";
import { withoutReview } from "../timeline/watsonVerdicts.js";
import { capDisclosure } from "../synthCaps.js";
import { promptDescription } from "./promptDescription.js";
import { aiSpan } from "./aiSpan.js";
import {
  adversaryHintBlock,
  cloudCoverageBlock,
  knownUnknownsBlock,
  type PromptBlockContext,
} from "./promptBlocks.js";
import { fenceEvidence } from "./evidenceRule.js";

/**
 * The narrative blocks that surround the synthesis timeline, and the two places they are
 * concatenated (#453, split from `buildSynthesisPrompt`).
 *
 * Sibling to `synthesisPromptEvents.ts`, which owns the timeline itself. Everything here is a block
 * of prose or a rendered list; nothing here decides which events the model sees.
 *
 * WHY THE TWO CONCATENATIONS LIVE TOGETHER. The blocks are joined twice — once to size the fixed
 * overhead against the token budget, once to build the prompt actually sent — and the two orders
 * must agree or the budget is measured against a prompt that was never assembled. `estimateTokens`
 * is `ceil(length / 4)`, so summing per-block estimates is NOT the same number as estimating the
 * joined string; both callers must therefore join the same way. `leadingBlocks` is the shared
 * prefix, which is what makes that agreement structural rather than a comment asking you to notice.
 */

/** What the block builders need: the KEV catalog, the learned-pattern store, and the gap blocks. */
export interface SynthesisPromptContext extends PromptBlockContext {
  readonly opts: PromptBlockContext["opts"] & {
    learnedPatternStore?: LearnedPatternStore;
    hostDuplicateDismissalStore?: Pick<HostDuplicateDismissalStore, "load">; // #3250
  };
}

/** Every block, in the order they are concatenated. Field order here IS the prompt order. */
export interface SynthesisBlocks {
  incidentTypeBlock: string;
  mainSourceBlock?: string; // #2594 — right after the incident type
  scopeNote: string;
  contextBlock: string;
  graphBlock: string;
  beaconBlock: string;
  /** Hosts far busier than their peers or their own usual rate, as leads to verify. */
  hostSpikeBlock: string;
  /** Accounts an Entra ID Protection export rates at risk (#4012). */
  entraRiskBlock?: string;
  attackPhaseBlock: string;
  unknownsBlock: string;
  /** What this case holds per source and host, and the rules for negative answers (#1588). */
  collectionInventoryBlock: string;
  cloudCoverageBlock: string;
  adversaryBlock: string;
  notebookBlock: string;
  analystHypothesesBlock: string;
  refutedHypothesesBlock: string;
  priorHuntsBlock: string;
  playbookProgressBlock: string;
  satisfiedBlock: string;
  pinnedBlock: string;
  reanswerBlock: string;
  observationsBlock: string;
  existingFindings: string;
  openThreads: string;
  falsePositiveBlock: string;
  authorizedContextBlock: string;
  emulationAgentBlock: string;
  /** Launches before the first script-file write, per host, to weigh as entry candidates (#1968). */
  entryCandidatesBlock: string;
  learnedPatternsBlock: string;
  /** Rows that state configuration, not activity (#4042). */
  postureBlock?: string;
}

/** The blocks the caller loads before the skip-hash, passed through unchanged. */
export interface PreloadedBlocks {
  observationsBlock: string;
  notebookBlock: string;
  analystHypothesesBlock: string;
  refutedHypothesesBlock: string;
  priorHuntsBlock: string;
  playbookProgressBlock: string;
  incidentTypeBlock: string;
  mainSourceBlock?: string; // #2594
  huntMode?: boolean; // #2670: hunt framing replaces the attack-phase digest
}

export interface BlockInput {
  caseId: string;
  state: InvestigationState;
  scope: ScopeWindow;
  markers: FalsePositiveMarker[];
  scopedEvents: ForensicEvent[];
  preloaded: PreloadedBlocks;
  /** Canonical host identity for this run — forwarded to every block that renders or ranks a host. */
  aliasIndex?: HostAliasIndex;
  /** Built once per run by synthesis.ts (#1588); absent in callers that do not build one. */
  collectionInventory?: CollectionInventory;
}

/**
 * Build every derived block. The DERIVED ones (graph, beacons, phases, unknowns, adversary,
 * satisfied) are computed AFTER the skip-hash by construction — they are made here, and the hash is
 * taken over `preloaded` — so they never affect skip-if-unchanged.
 */
export async function buildSynthesisBlocks(
  ctx: SynthesisPromptContext,
  input: BlockInput,
): Promise<SynthesisBlocks> {
  const { caseId, state, scope, markers, scopedEvents, preloaded, aliasIndex } = input;
  // Loaded FIRST, before getKevCatalog() and knownUnknownsBlock(), because that is where the
  // original read it. A dismissal recorded during those awaits would otherwise land in this block
  // while the rest of the run reflects the earlier snapshot — and a load failure would now surface
  // after the KEV work rather than instead of it.
  const learnedPatternsBlock = await buildLearnedPatterns(ctx, caseId);
  const distinct = await loadDistinctBareHosts(ctx.opts.hostDuplicateDismissalStore, caseId);
  const satisfied = buildSatisfiedBlock(state, scopedEvents, distinct);
  const cover = falsePositiveCover(state, markers); // #4192: the host, account and time each mark is about
  return {
    ...preloaded,
    scopeNote: buildScopeNote(scope),
    // Compact, corroborated context (compromised assets + threat-intel verdicts + KEV hits) so the
    // model grounds findings/attacker-path in structure instead of inferring blind.
    contextBlock: buildSynthesisContext(state, scopedEvents, await ctx.getKevCatalog(), aliasIndex),
    // Structured causal evidence (investigation-guidance #5): the deterministic ATTACK GRAPH
    // (spawn/file-lineage/lateral/network edges with confidence+rule — previously fed only to
    // ask()/suggestHunts(), never the call that writes findings), the statistically-confirmed
    // periodic-beacon candidates, and the activity-phase digest. These give synthesis the cross-host
    // structure it was inferring blind from truncated prose.
    graphBlock: buildGraphContext(
      { ...state, forensicTimeline: scopedEvents },
      { maxEdges: DEFAULT_MAX_GRAPH_EDGES },
    ),
    beaconBlock: buildBeaconDigest(caseBeacons(scopedEvents, state.iocs), undefined, aliasIndex),
    // The report's host-activity spikes, over the SCOPED forensic timeline, as leads (hostSpikeLeads.ts).
    hostSpikeBlock: buildHostSpikeBlock(scopedEvents),
    // The whole forensic timeline: a risk state can be dated after the scope window it speaks about.
    entraRiskBlock: buildEntraRiskBlock(state.forensicTimeline, markers),
    // A hunt case (#2670) has no incident to phase: the digest would push the model toward a kill chain.
    attackPhaseBlock: preloaded.huntMode ? "" : buildAttackPhaseDigest(buildAttackPhases(scopedEvents)),
    // Known unknowns (#165): the gaps in the story (silent windows, uncovered ATT&CK phases,
    // likely-next techniques) so the model builds on what's MISSING instead of glossing over it.
    // Plus the (env-gated, default OFF) candidate-actor block.
    unknownsBlock: await knownUnknownsBlock(ctx, state, scopedEvents, caseId, aliasIndex),
    collectionInventoryBlock: input.collectionInventory
      ? withBreak(renderCollectionInventory(input.collectionInventory))
      : "",
    // Per-upload cloud coverage (#1063): what each CloudTrail/GCP/Azure/M365/Workspace upload can
    // and cannot answer, so a missing category is never read as "nothing happened".
    cloudCoverageBlock: await cloudCoverageBlock(ctx, caseId),
    adversaryBlock: adversaryHintBlock(state),
    satisfiedBlock: satisfied.block,
    // Watson's findings are listed once, there, and left out of the EXISTING FINDINGS echo below.
    pinnedBlock:
      buildWatsonFindingsBlock(state, markers) +
      buildCurrentKeyQuestionsBlock(state) +
      buildPinnedBlock(state),
    reanswerBlock: buildReanswerBlock(state, markers, satisfied.questionIds),
    existingFindings: buildFindingsEcho(findingsInPlay(state, markers, scope)),
    openThreads: buildOpenThreads(state),
    falsePositiveBlock: buildFalsePositiveContext(markers, cover),
    // Rabbit-hole detection (#13): authorized-test / known-good-tool markers are RETAINED as shaping
    // context (a sanctioned pentest during the window is signal, not just noise), not merely erased.
    authorizedContextBlock: buildAuthorizedContextBlock(markers, cover),
    // #1957: a Caldera sandcat agent in the SCOPED forensic timeline, stated as a fact to weigh.
    emulationAgentBlock: buildEmulationAgentBlock(scopedEvents),
    // #1968: launches just before the first script write in the SCOPED forensic timeline, to weigh.
    entryCandidatesBlock: buildEntryCandidatesBlock(scopedEvents),
    learnedPatternsBlock,
    postureBlock: buildPostureBlock(scopedEvents),
  };
}

function buildScopeNote(scope: ScopeWindow): string {
  if (!hasScope(scope)) return "";
  return (
    `INVESTIGATION SCOPE: only consider activity from ${scope.start ?? "the beginning"} to ` +
    `${scope.end ?? "now"}. Events outside this window have already been removed below.\n\n`
  );
}

/**
 * The case without the findings the analyst cleared as false positive and those only out-of-scope
 * evidence backs. Only these may be echoed to the model as its previous findings; the ones left out
 * are not re-issued, and the unshown carry keeps those that are merely out of scope.
 */
export function findingsInPlay(
  state: InvestigationState,
  markers: FalsePositiveMarker[],
  scope: ScopeWindow,
): InvestigationState {
  const inScope = projectScope(state, scope).findings;
  return { ...state, findings: applyFalsePositive({ ...state, findings: inScope }, markers).findings };
}

/**
 * Cap the existing-findings echo (a big import can produce 100s of auto-findings). Append the prior
 * run's corroboration label (investigation-guidance #6) so the model sees which of its own earlier
 * claims were weak/uncorroborated and can strengthen or drop them this run. Each line carries the
 * prior severity (the live-intrusion rank for a simulation-capped finding) so the model does not
 * re-guess it from the title every run and drift the grade. Exported for tests.
 */
export function buildFindingsEcho(state: InvestigationState): string {
  const echoed = echoedFindings(state);
  const detailed = detailedFindingIds(echoed);
  const echoable = state.findings.filter((f) => !isWatsonItem(f)).length;
  const cut = capDisclosure(echoed.length, echoable, "findings, severest first");
  const lines =
    echoed
      .map((f) => {
        const corr = corroborationLabel(f);
        const head = `[${f.id}] (severity: ${echoRank(f)}) ${aiSpan(f.title)}${corr ? ` — ${corr}` : ""}`;
        return detailed.has(f.id) ? head + findingDetail(f) : head;
      })
      .join("\n") || "(none yet)";
  return cut ? `${cut}\n${lines}` : lines;
}

const FINDINGS_ECHO_CAP = 150;

/**
 * The findings the model is shown, in the order it sees them. One ranking for the echo and for the
 * #2006 carry-forward, so the two cannot drift: what is not here, the model never saw.
 */
export function echoedFindings(state: InvestigationState): InvestigationState["findings"] {
  // #1994: rank before the cut so detection backfill cannot push the model's own findings out by
  // store order. Array.sort is stable, so equal severities keep insertion order.
  // Watson's findings are not echoed: the WATSON FINDINGS block lists them as not to be re-issued.
  const ranked = state.findings
    .filter((f) => !isWatsonItem(f))
    .sort((a, b) => SEVERITY_RANK[echoRank(a)] - SEVERITY_RANK[echoRank(b)]);
  return ranked.slice(0, FINDINGS_ECHO_CAP);
}

/**
 * What each finding said last run (#1586). Findings are rewritten wholesale every synthesis, and the
 * model used to see only titles — so a resynthesis silently dropped details (a script name, a netsh
 * command) whose rows were still in the timeline. The severest findings get the detail; the rest
 * stay title-only so a case with hundreds of auto-findings does not spend the timeline's budget.
 */
const FINDING_DETAIL_COUNT = 80;
const FINDING_DETAIL_CHARS = 300;
const FINDING_CITED_IDS = 8;

export const EXISTING_FINDINGS_HEADER =
  'EXISTING FINDINGS (update by id, do not duplicate). "(severity: X)" is the severity a finding carried last ' +
  "run — keep it unless the evidence now supports a different grade. Indented lines show what a finding said last run and " +
  "the events it cited and its ATT&CK tags. Keep every concrete detail it names (file, command, host, account, " +
  "time) and every ATT&CK tag unless the evidence now contradicts it — then say why in the new description:";

function detailedFindingIds(findings: readonly Finding[]): Set<string> {
  return new Set(
    findings
      .map((f, i) => ({ f, i }))
      .sort((a, b) => SEVERITY_RANK[echoRank(a.f)] - SEVERITY_RANK[echoRank(b.f)] || a.i - b.i)
      .slice(0, FINDING_DETAIL_COUNT)
      .map(({ f }) => f.id),
  );
}

// A finding capped by the simulation verdict (#1595) keeps its live-intrusion rank here, so the cap
// never starves it of detail in the next run's prompt.
// A Watson demotion (#2682) is echoed at the severity synthesis gave: the save applies the verdict again,
// so the model never adopts it as its own grade and the finding keeps Watson's mark and Undo.
const echoRank = (f: Finding): Finding["severity"] =>
  f.simulation?.originalSeverity ?? (f.watsonReview ? withoutReview(f).severity : f.severity);

function findingDetail(f: Finding): string {
  const said = oneLine(f.description ?? "");
  const cited = (f.relatedEventIds ?? []).slice(0, FINDING_CITED_IDS);
  // The tags it carried last run (#1684): without them a re-run re-guessed each finding's
  // techniques from the title and dropped ones the unchanged evidence still supported.
  const tags = f.mitreTechniques ?? [];
  return (
    (said ? `\n    said: ${saidText(said)}` : "") +
    (cited.length ? `\n    cites: ${cited.join(", ")}` : "") +
    (tags.length ? `\n    tags: ${tags.join(", ")}` : "")
  );
}

const oneLine = (text: string): string => text.replace(/\s+/g, " ").trim();

/** The description as the model sees it; marked as AI text only when the renderer kept it whole. */
function saidText(said: string): string {
  const shown = promptDescription(said, FINDING_DETAIL_CHARS);
  return shown === said ? aiSpan(shown) : shown;
}

/** Blocks end with a blank line so the next one starts cleanly; "" stays "". */
const withBreak = (block: string): string => (block ? `${block}\n\n` : "");

function buildOpenThreads(state: InvestigationState): string {
  return (
    state.openThreads
      .filter((t) => t.status === "open")
      .map((t) => `[${t.id}] ${t.description}`)
      .join("\n") || "(none open)"
  );
}

/**
 * Learn from dismissals (#65): recurring reasoned dismissals → a "PREVIOUSLY DISMISSED PATTERNS"
 * block that DOWN-WEIGHTS (not excludes) new look-alike activity. Distinct from the false-positive
 * and authorized-context blocks: those act on EXACT current markers; this generalizes. Env-tunable
 * recurrence floor. Best-effort/optional — no store configured means no block.
 */
async function buildLearnedPatterns(ctx: SynthesisPromptContext, caseId: string): Promise<string> {
  const store = ctx.opts.learnedPatternStore;
  if (!store) return "";
  const minCount = Number(process.env.DFIR_LEARNED_PATTERN_MIN_COUNT) || undefined;
  return buildLearnedPatternsBlock(await store.load(caseId), minCount);
}

/**
 * Import-satisfaction (investigation-guidance #8, phase 2): a collection this case previously
 * recommended (prior nextSteps / unknown questions carrying a structured collect target) whose host
 * now HAS matching events was fulfilled — stop re-recommending it and re-evaluate the question it
 * served. The served question ids join the re-answer set so the model reconsiders them with the new
 * evidence.
 */
function buildSatisfiedBlock(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  distinctBareHosts?: ReadonlySet<string>, // dismissed as different machines (#3250)
): { block: string; questionIds: Set<string> } {
  const satisfied = detectSatisfiedCollections(state, scopedEvents, 3, distinctBareHosts);
  return {
    block: COLLECT_WINDOW_RULE + buildSatisfiedCollectionsBlock(satisfied), // #3231: window rule always
    questionIds: new Set(satisfied.filter((s) => s.target.from === "question").map((s) => s.target.refId)),
  };
}

/**
 * Analyst-pinned open questions: tell the model to address each (answer when the evidence now
 * supports it) and keep them. They're re-merged into the output downstream so they persist.
 */
function buildPinnedBlock(state: InvestigationState): string {
  const pinned = state.keyQuestions.filter((q) => q.pinned);
  if (!pinned.length) return "";
  return (
    `OPEN QUESTIONS TO ADDRESS (include EACH in keyQuestions with the SAME id; answer with ` +
    `status/answer + supporting relatedEventIds if the evidence now supports it, else status ` +
    `"unknown" with a 'pointer' to the artifact to collect):\n` +
    pinned.map((q) => `[${q.id}] ${q.question}`).join("\n") +
    "\n\n"
  );
}

/**
 * A finding just confirmed false-positive forces a re-answer of any key question that cited it as
 * support — otherwise a question "answered" from a finding the analyst just rejected would keep
 * looking answered until the model happens to reconsider it unprompted. The sanitize pass after the
 * AI call is the deterministic backstop for when the model ignores this and echoes the stale answer.
 * Exported for tests.
 */
export function buildReanswerBlock(
  state: InvestigationState,
  markers: FalsePositiveMarker[],
  satisfiedQuestionIds: Set<string>,
): string {
  // A Set, not a scan of the kept list per finding: that was quadratic and froze the server (#3916).
  const keptIds = new Set(applyFalsePositive(state, markers).findings.map((k) => k.id));
  const droppedFindingIds = new Set(state.findings.filter((f) => !keptIds.has(f.id)).map((f) => f.id));
  const toReanswer = state.keyQuestions.filter((q) => {
    if (q.pinned) return false;
    // A question whose recommended collection was just satisfied (#8 phase 2) must be re-evaluated
    // with the evidence now present, not left showing its old "unknown".
    if (satisfiedQuestionIds.has(q.id)) return true;
    if ((q.relatedFindingIds ?? []).some((id) => droppedFindingIds.has(id))) return true;
    // Fallback for a question that predates relatedFindingIds (or whose answer only ever named the
    // finding in prose): its free-text pointer/answer still cites the now-rejected finding.
    return [...droppedFindingIds].some(
      (id) => textMentionsFindingId(q.pointer, id) || textMentionsFindingId(q.answer, id),
    );
  });
  if (!toReanswer.length) return "";
  return (
    `QUESTIONS TO RE-ANSWER (a finding backing this answer was just confirmed a FALSE POSITIVE — ` +
    `re-evaluate using ONLY the CURRENT findings/evidence, ignoring the rejected finding entirely; ` +
    `if nothing else supports it, set status "unknown", clear the answer, and set relatedFindingIds ` +
    `to []):\n` +
    toReanswer.map((q) => promptLine(`[${q.id}] ${q.question} (previously: "${q.answer}")`)).join("\n") +
    "\n\n"
  );
}

/** The blocks that precede the timeline, in prompt order. Shared by both concatenations below. */
function leadingBlocks(b: SynthesisBlocks): string {
  return (
    b.incidentTypeBlock +
    (b.mainSourceBlock ?? "") +
    b.scopeNote +
    b.contextBlock +
    b.graphBlock +
    b.beaconBlock +
    b.hostSpikeBlock +
    (b.entraRiskBlock ?? "") +
    (b.postureBlock ?? "") +
    b.attackPhaseBlock +
    b.unknownsBlock +
    b.collectionInventoryBlock +
    b.cloudCoverageBlock +
    b.adversaryBlock +
    b.notebookBlock +
    b.analystHypothesesBlock +
    b.refutedHypothesesBlock +
    b.priorHuntsBlock +
    b.playbookProgressBlock +
    b.satisfiedBlock +
    b.pinnedBlock +
    b.reanswerBlock +
    b.observationsBlock
  );
}

/**
 * The fixed overhead the timeline has to fit around: every block plus the running notes, WITHOUT
 * the section headers. Estimated as one joined string because `estimateTokens` rounds up per call.
 */
export function overheadSourceText(b: SynthesisBlocks, lastSummary: string): string {
  return (
    leadingBlocks(b) +
    b.existingFindings +
    b.openThreads +
    b.falsePositiveBlock +
    b.authorizedContextBlock +
    b.emulationAgentBlock +
    b.entryCandidatesBlock +
    b.learnedPatternsBlock +
    lastSummary
  );
}

export interface TimelineSection {
  timelineText: string;
  /** The scoped total, which the header reports against what was actually shown. */
  scopedCount: number;
  truncatedNote: string;
  contextLegend: string;
  lastSummary: string;
  /** NEWLY PROMOTED EVIDENCE (#1586), built from the rows the final prompt actually shows. */
  promotedBlock?: string;
}

export function assembleUserPrompt(b: SynthesisBlocks, t: TimelineSection): string {
  return (
    leadingBlocks(b) +
    `FORENSIC TIMELINE (${t.scopedCount} dated events${t.truncatedNote}).${t.contextLegend}\n${fenceEvidence("timeline", t.timelineText)}\n\n` +
    `${EXISTING_FINDINGS_HEADER}\n${fenceEvidence("findings", b.existingFindings)}\n\n` +
    (t.promotedBlock ? `${t.promotedBlock}\n\n` : "") +
    `CURRENTLY OPEN THREADS (close by id in threadsClosed when the evidence resolves them):\n${b.openThreads}\n\n` +
    (b.falsePositiveBlock ? `${b.falsePositiveBlock}\n\n` : "") +
    (b.authorizedContextBlock ? `${b.authorizedContextBlock}\n\n` : "") +
    (b.emulationAgentBlock ? `${b.emulationAgentBlock}\n\n` : "") +
    (b.entryCandidatesBlock ? `${b.entryCandidatesBlock}\n\n` : "") +
    (b.learnedPatternsBlock ? `${b.learnedPatternsBlock}\n\n` : "") +
    `Running notes: ${t.lastSummary ? aiSpan(t.lastSummary) : "(none)"}\n\nReturn the JSON conclusions.`
  );
}
