import { flagContradictedAnswers } from "../answerContradiction.js";
import { backfillEntraRiskLeads, stampEntraRisk } from "../entraRisk.js";
import { applyBurstGapQuestions } from "../burstGapQuestions.js";
import type { CollectionInventory } from "../collectionInventory.js";
import type { MainSourceResult } from "../caseMainSource.js";
import { withCloudSeedQuestions } from "../cloudKeyQuestions.js";
import { applyNegativeAnswerCoverage } from "../negativeAnswerCoverage.js";
import { buildAssetGraph } from "../assetGraph.js";
import { buildEvidenceGraph } from "../evidenceGraph.js";
import { applyFalsePositive, falsePositiveEventIds, type FalsePositiveMarker } from "../falsePositive.js";
import {
  capIntelOnlyFindings,
  buildIntelCorroborationSteps,
  groundAndScoreFindings,
} from "../findingGrounding.js";
import { scoreFindingsRelevance } from "../findingRelevance.js";
import { reconsiderKeyQuestions } from "../fpCascade.js";
import { backfillSilenceGapFindings } from "../gapDetect.js";
import { backfillHostHistoryNote, gapOptionsFor } from "../gapHostHistory.js";
import { backfillActivityWaveFinding, detectGapsWithWaves } from "../activityWaves.js";
import { backfillHighSeverityFindings, rederiveAutoFindingTechniques } from "../highSeverityFindings.js";
import { refineFindingTechniques } from "../findingTechniqueRefine.js";
import { AUTO_FINDING_ID_PREFIX } from "../responseSchema.js";
import { backfillDefenderEpisodeFindings } from "../defenderEpisodeFindings.js";
import { backfillScriptCommandFindings } from "../scriptBlockCommandFindings.js";
import { backfillScriptC2Findings } from "../scriptBlockC2Findings.js";
import type { HostAliasIndex } from "../hostAlias.js";
import { shortHost } from "../iocAnchors.js";
import { extractCveIds, matchKevEntries, type KevCatalog } from "../kev.js";
import { eventCveIdsForCorroboration } from "../kevEventCves.js";
import type { PlaybookTask } from "../playbook.js";
import { demoteCompletedNextSteps } from "../priorWork.js";
import {
  isDeterministicFindingId,
  renameForgedFindingIds,
  resolveCitedEventIds,
  type deltaSchema,
} from "../responseSchema.js";
import { autoFindingSupport, coveredEventIds, dropAutoCoveredByDismissal } from "./groupedCitation.js";
import { recoverProseCitations, type ProseRecovery } from "./findingCitations.js";
import { inheritPriorCitations, type CitationCarry } from "./synthesisCitationCarry.js";
import type { ScopeWindow } from "../scope.js";
import type { SourceTrustMap } from "../sourceTrust.js";
import type { StateStore } from "../stateStore.js";
import type { ForensicEvent, InvestigationQuestion, InvestigationState } from "../stateTypes.js";
import { mergeDelta, type WindowContext } from "../stateMerge.js";
import { guardWatsonQuestion, keepWatsonAnswers } from "../timeline/watsonQuestions.js";
import {
  annotateWatsonFindings,
  clearWatsonStepBadges,
  dropUndoneWatsonLinks,
  keepWatsonItems,
  splitWatsonReissues,
  watsonCitationSources,
  watsonItemsOf,
  withWatsonFindings,
  type WatsonItemsSource,
} from "../timeline/watsonItems.js";
import { yieldToEventLoop } from "../yieldToEventLoop.js";
import { loadCloudCoverageSummary, type CloudCoverageStore } from "../cloudCoverage.js";
import { applyCloudAccessQualification } from "../cloudAccessQualification.js";

/**
 * Folding the model's delta back into the case (#418).
 *
 * The second half of `synthesize`, split out for the same reason the prompt builder was: it is a
 * different kind of work. Nothing here talks to a model. It takes one parsed delta and applies a
 * fixed sequence of DETERMINISTIC corrections to it — and each step in that sequence is a safety net
 * someone added after the model got something wrong:
 *
 *   - findings and techniques are REPLACED, IOCs and events PRESERVED (a text-only pass cannot
 *     re-derive 400 hashes a THOR import found)
 *   - anything the analyst confirmed a false positive is dropped again even if the model re-added it
 *   - every Critical/High event the model left uncovered gets a finding anyway
 *   - a key question that still cites a rejected finding is forced back to "unknown"
 *   - an answer asserting an absence the timeline contradicts is downgraded to "partial"
 *   - an uncited, single-source or intel-only finding has its confidence and severity capped
 *
 * Every one of them only ever LOWERS a claim. That is the invariant worth protecting here: the
 * deterministic passes can refuse to believe the model, never the other way round.
 *
 * `carryOutOfWindowFindings` is the one export that is NOT part of that sequence. It runs after
 * grading, from `synthesize`, and it neither raises nor lowers anything: it re-attaches deterministic
 * findings a WIDER earlier run persisted outside this run's window, byte for byte, so narrowing the
 * scope hides them instead of deleting them (#751).
 */

/**
 * Keep analyst-ACCEPTED techniques across a synthesis, which replaces the MITRE table wholesale.
 *
 * `replaceConclusions` empties `mitreTechniques` so each run rebuilds the model's assessment rather
 * than accumulating it. A technique the analyst accepted from a second opinion is not the model's
 * assessment — it is them overruling it — and it has no finding or event behind it to be re-derived
 * from, so the replace simply erased it. Re-accepting was no help either: a later second-opinion
 * run diffs against a case that no longer holds the technique and produces a fresh PENDING delta,
 * so the durability re-application had nothing accepted to re-apply.
 *
 * Exactly the reason pinned questions are carried across the same replace, one step below. #893.
 */
function preserveAcceptedTechniques(
  before: InvestigationState,
  next: InvestigationState,
): InvestigationState {
  const accepted = before.mitreTechniques.filter((t) => t.analystAccepted);
  if (accepted.length === 0) return next;
  const acceptedIds = new Set(accepted.map((t) => t.id));
  // Re-derived by the model this run: keep its fresh name and finding links, but remember it was
  // also accepted, so the next replace does not drop it either.
  const kept = next.mitreTechniques.map((t) =>
    acceptedIds.has(t.id) && !t.analystAccepted ? { ...t, analystAccepted: true as const } : t,
  );
  const present = new Set(kept.map((t) => t.id));
  return { ...next, mitreTechniques: [...kept, ...accepted.filter((t) => !present.has(t.id))] };
}

/**
 * Keep analyst-pinned questions across a synthesis (it replaces keyQuestions wholesale). A pinned
 * question synthesis answered takes the model's answer — except one Watson wrote: the analyst
 * applied that answer, so it stays, and a different model status is kept as `synthesisDisagrees`.
 */
function mergePinnedQuestions(
  pinned: InvestigationQuestion[],
  current: InvestigationQuestion[],
): InvestigationQuestion[] {
  if (pinned.length === 0) return current;
  const byId = new Map(current.map((q) => [q.id, q]));
  for (const p of pinned) {
    const cur = byId.get(p.id);
    // Watson's answer and the analyst's own (#3215): captured here, before the deterministic passes.
    if (p.author === "watson" || p.analystEdit) byId.set(p.id, guardWatsonQuestion(p, cur));
    else byId.set(p.id, cur ? { ...cur, pinned: true } : p);
  }
  return [...byId.values()];
}

/** What folding one delta needs. No providers and no AI — this half never calls a model. */
export interface DeltaFoldContext {
  readonly opts: { stateStore: StateStore; cloudCoverageStore?: CloudCoverageStore };
  mergeWithAliases(
    state: InvestigationState,
    delta: Parameters<typeof mergeDelta>[1],
    ctx: WindowContext,
  ): Promise<InvestigationState>;
}

export interface DeltaFoldInput {
  caseId: string;
  /** The correlated pre-call snapshot the model reasoned over. */
  state: InvestigationState;
  delta: ReturnType<typeof deltaSchema.parse>;
  markers: FalsePositiveMarker[];
  scopedEvents: ForensicEvent[];
  playbookTasks: PlaybookTask[];
  /** What the case holds (#1588); the negative-answer backstop reads it. Absent → no backstop. */
  inventory?: CollectionInventory;
  /** Canonical host for a raw asset spelling — the same resolution the inventory was built with. */
  hostOf?: (raw: string) => string;
  /**
   * The prompt's grouped rows (#1702): representative event id → every event id it stood for. The
   * model saw one row per burst, so a finding citing the representative covers the whole burst.
   * Absent → each finding covers exactly the ids it cites.
   */
  membersOf?: ReadonlyMap<string, readonly string[]>;
  /**
   * The event ids the prompt printed on their own line (#1754). A finding that cites none of the
   * scoped events gets the ids its own text names, from this set only. Absent → no recovery.
   */
  promptEventIds?: ReadonlySet<string>;
  /**
   * Ids of the prior findings the model was shown (#2047). Present: a shown finding re-issued with
   * no citation keeps its prior ones. Absent (a dry run): no inheritance, so second-opinion model B
   * stays independent of the stored state.
   */
  echoedFindingIds?: ReadonlySet<string>;
  /** A tenant-log case with no host (#2555): the cloud key questions are seeded as pinned. */
  cloudOnly?: boolean;
  /** The case's main evidence source (#2559): which tool the coverage backstop's steps name. */
  mainSource?: Pick<MainSourceResult, "effective">;
  /**
   * The case scope window. Its end (#3204): an empty hunt launched before it settles no negative
   * answer. The window itself bounds the Entra at-risk leads (#4012).
   */
  scope?: ScopeWindow;
}

export interface DeltaFoldResult {
  next: InvestigationState;
  /** How many findings the safety net had to add — a proxy for what the model missed (#74). */
  highSeverityBackfillCount: number;
  /** The scoped event ids synthesis considered; the grading pass grounds against these. */
  eligibleIds: Set<string>;
  /** Delta finding ids that survived the false-positive filter. */
  surviving: Set<string>;
  /**
   * The delta the fold actually applied — the caller's, with any invented deterministic finding id
   * renamed (#787). Grading reads the delta again for the model's relevance verdict and must key on
   * these ids, not the ones the model sent, or a renamed finding silently loses that verdict.
   */
  delta: ReturnType<typeof deltaSchema.parse>;
  /** Findings that got their citations from their own text (#1754), for the caller's log. */
  recoveredCitations: ProseRecovery["recovered"];
  /** Findings that took their prior citations back (#2047), for the caller's log. */
  inheritedCitations: CitationCarry["inherited"];
}

/**
 * The fixed sequence, in order. Each step is one deterministic correction; the order matters and is
 * pinned by `synthesizeCharacterisation`, so read this as the spec and the helpers below as detail.
 *
 * Dry run (second-opinion Pass 1) uses the same path: the result is returned WITHOUT persisting or
 * any side effect, and without folding in accepted deltas, so model B stays an independent opinion.
 */
export async function foldSynthesisDelta(
  ctx: DeltaFoldContext,
  input: DeltaFoldInput,
): Promise<DeltaFoldResult> {
  const { caseId, state, markers, scopedEvents, playbookTasks, inventory, hostOf, membersOf } = input;
  // ONE normalization for the whole fold (#787). Everything below reads the delta again — the event
  // back-links here, the relevance verdict in grading — and each read matches the model's ids
  // against the ids the merge persisted. Renaming inside the merge alone would leave those reads
  // looking for an id that no longer exists, silently dropping both.
  // The same holds for the events a finding or hypothesis cites (#1693): a decorated id (`e_cld-e1`,
  // `~[cld-e1]`) resolves here, once, against the events this run was shown — never onto one outside
  // the window or one the analyst rejected.
  const shownIds = new Set(scopedEvents.map((e) => e.id));
  // A re-issued Watson finding is dropped before the rename; what synthesis said is the disagreement.
  const { findings: modelFindings, disagreements } = splitWatsonReissues(
    input.delta.findings,
    state.findings,
  );
  const resolved = resolveCitedEventIds(
    renameForgedFindingIds(
      // #4056: synthesis draws conclusions, it does not write evidence. Imported rows are never
      // added or changed by the reply, whoever built the delta.
      { ...input.delta, findings: modelFindings, forensicEvents: [] },
      new Set(state.findings.map((f) => f.id)),
    ),
    shownIds,
  );
  // A finding that still cites nothing gets the ids its own text names (#1754) — before the merge, so
  // the event back-links, the dismissal reach and the High backfill all read them as citations.
  const { delta: recoveredDelta, recovered: recoveredCitations } = input.promptEventIds
    ? recoverProseCitations(resolved, input.promptEventIds, shownIds)
    : { delta: resolved, recovered: [] };
  // A re-issued finding that still cites nothing takes back its prior, in-scope citations (#2047).
  const { delta: citedDelta, inherited: inheritedCitations } = input.echoedFindingIds
    ? inheritPriorCitations(recoveredDelta, {
        backing: supportingEventIds(state, markers),
        echoedIds: input.echoedFindingIds,
        scopedIds: shownIds,
      })
    : { delta: recoveredDelta, inherited: [] };
  // Citations are settled: a model finding's tags follow the sub-techniques its rows carry (#2556).
  const delta = refineFindingTechniques(
    citedDelta,
    new Map(state.forensicTimeline.map((e) => [e.id, e] as const)),
    membersOf,
  );
  // Anchor finding timestamps to the last real event time (fallback: existing state time).
  const ts = state.forensicTimeline[state.forensicTimeline.length - 1]?.timestamp || state.updatedAt;
  const merged = await replaceConclusions(ctx, state, delta, ts, shownIds);
  await yieldToEventLoop(); // #2058: the merge and the backfills each take seconds on a large case
  // Safety net: drop anything confirmed false-positive even if the model re-introduced it. Then the
  // analyst's Watson findings go back in, so back-links, the backfills' coverage and the key-question
  // reset all count them as surviving findings.
  const filtered = withWatsonFindings(
    applyFalsePositive(merged, markers),
    state.findings,
    rejectedWatsonIds(state, markers),
  );
  const surviving = new Set(filtered.findings.map((f) => f.id));
  const benign = falsePositiveEventIds(markers);
  const linked = dropAutoCoveredByDismissal(
    linkEventsToFindings(
      filtered,
      [...delta.findings, ...watsonCitationSources(filtered, benign)],
      surviving,
      membersOf,
    ),
    autoFindingSupport(state),
  );

  // The backfills are restricted to the events synthesis actually considered.
  const eligibleIds = new Set(scopedEvents.map((e) => e.id));
  const netted = applyBackfills(linked, scopedEvents, eligibleIds, ts, state, markers);
  // #4012: an account Entra rates at risk that no finding above names gets its own lead.
  const leadInput = { scope: input.scope ?? {}, markers, prior: state.findings, timestamp: ts };
  const withRiskLeads = backfillEntraRiskLeads(netted.state, leadInput);
  await yieldToEventLoop();
  const {
    state: pinnedQs,
    latestQuestions,
    latest,
  } = await preservePinnedQuestions(ctx, caseId, withRiskLeads);
  const pinned = preserveAcceptedTechniques(state, withCloudSeedQuestions(pinnedQs, !!input.cloudOnly));
  let next = correctKeyQuestions(pinned, state, scopedEvents);
  // A grouped row that hid distinct command lines gets a system-made Key Question (#2681).
  next = {
    ...next,
    keyQuestions: applyBurstGapQuestions(next.keyQuestions, {
      membersOf,
      events: next.forensicTimeline,
      findings: next.findings,
    }),
  };
  // The techniques the timeline CARRIES are deliberately not folded in here (#893). This used to
  // union the scoped events' ids into the table so the ones the model didn't echo — especially the
  // Info/Low discovery phase (whoami/net group/findstr password/cat .env) tagged by the importers —
  // still reached the MITRE panel and the report. It worked, and it wrote them into PERSISTED
  // state, where the analyst could no longer get them out: dismissing the only event carrying one
  // left the row behind, because scope and the false-positive filter drop events at projection
  // rather than from state and nothing downstream removes an aggregate row.
  //
  // Those techniques are derived at projection now (analysis/eventTechniques.ts), from the events
  // that survive both filters, so they still appear and a dismissal still takes them away. What
  // this fold persists is what the model ASSERTED — a conclusion about the case rather than a
  // restatement of an event tag.
  next = demoteCompletedSteps(next, playbookTasks);
  // A negative answer the case could not have seen is not settled, and a step that asks for a
  // cleared log is flagged (#1588). After the model's own steps are in, so dedupe sees them.
  if (inventory)
    next = applyNegativeAnswerCoverage(next, inventory, {
      scopedEvents,
      ...(hostOf ? { hostOf } : {}),
      ...(input.mainSource ? { mainSource: input.mainSource } : {}),
      ...(input.scope?.end ? { windowEnd: input.scope.end } : {}),
    });
  // A negative data-access answer resting on a permission-unknown cloud collection is not settled (#3231).
  const coverage = await loadCloudCoverageSummary(ctx.opts.cloudCoverageStore, caseId);
  next = { ...next, keyQuestions: applyCloudAccessQualification(next.keyQuestions, coverage) };
  // LAST: nothing after this changes a key question. Every pass above may have rewritten a Watson
  // answer the analyst applied; restore each one, keeping synthesis's view as a disagreement.
  next = { ...next, keyQuestions: keepWatsonAnswers(next.keyQuestions, latestQuestions, state.keyQuestions) };
  // Watson findings and next steps as stored now (applies and undos during the call), annotated.
  next = annotateWatsonFindings(keepWatsonItems(next, latest), disagreements, benign);
  next = dropUndoneWatsonLinks(clearWatsonStepBadges(next), state.findings);
  next = stampEntraRisk(next, markers); // #4012: after every pass that rewrites an answer

  return {
    next,
    highSeverityBackfillCount: netted.highSeverityBackfillCount,
    eligibleIds,
    surviving,
    delta,
    recoveredCitations,
    inheritedCitations,
  };
}

/**
 * Synthesis is an authoritative holistic reassessment: replace the CONCLUSIONS (findings, MITRE
 * techniques) rather than accumulate, so anything no longer supported by the in-scope timeline (e.g.
 * out-of-scope or removed events) is dropped.
 *
 * IOCs are OBSERVED INDICATORS (often from deterministic imports like THOR — 100s of hashes the
 * text-only synthesis can't re-derive), so they are PRESERVED and merged (deduped by value);
 * scope/legitimate still filter them at projection. Threads and the forensic timeline are preserved.
 */
function replaceConclusions(
  ctx: DeltaFoldContext,
  state: InvestigationState,
  delta: DeltaFoldInput["delta"],
  ts: string,
  shownIds: ReadonlySet<string>,
): Promise<InvestigationState> {
  const base = { ...state, findings: [], mitreTechniques: [] };
  return ctx.mergeWithAliases(base, delta, {
    windowSequence: 0,
    timestamp: ts,
    sourceScreenshots: [],
    // Two things at once (#787). `base` has no findings, so without this the merge would read the
    // model updating a deterministic finding by id as it INVENTING one. And this delta has already
    // been normalized at the top of the fold, so its ids are settled: passing them here is what
    // stops the merge renaming an id the fold just assigned a second time.
    knownFindingIds: new Set([...state.findings.map((f) => f.id), ...delta.findings.map((f) => f.id)]),
    // Event citations were resolved at the top of the fold too (#1693), against the events this run
    // was shown; the merge must not widen that to the whole timeline.
    knownEventIds: shownIds,
  });
}

/** Watson findings the analyst marked false positive — matched exactly as `applyFalsePositive` does. */
function rejectedWatsonIds(state: InvestigationState, markers: FalsePositiveMarker[]): Set<string> {
  const watson = state.findings.filter((f) => f.author === "watson");
  const live = new Set(applyFalsePositive({ ...state, findings: watson }, markers).findings.map((f) => f.id));
  return new Set(watson.filter((f) => !live.has(f.id)).map((f) => f.id));
}

/**
 * Back-link forensic events to the CORRECT findings using the synthesis output (each finding lists
 * the event ids it's based on). Replaces the extraction pass's guesses.
 */
function linkEventsToFindings(
  filtered: InvestigationState,
  citing: readonly Pick<DeltaFoldInput["delta"]["findings"][number], "id" | "status" | "relatedEventIds">[],
  surviving: Set<string>,
  membersOf?: ReadonlyMap<string, readonly string[]>,
): InvestigationState {
  const eventToFindings = new Map<string, string[]>();
  const eventById = new Map(filtered.forensicTimeline.map((e) => [e.id, e] as const));
  for (const f of citing) {
    if (!surviving.has(f.id)) continue;
    // A cited grouped row stands for its burst (#1702): a live finding covers every member, a
    // dismissed one only the members that are the same act (groupedCitation.ts).
    for (const eid of coveredEventIds(f, membersOf, eventById)) {
      const arr = eventToFindings.get(eid) ?? [];
      if (!arr.includes(f.id)) arr.push(f.id);
      eventToFindings.set(eid, arr);
    }
  }
  return {
    ...filtered,
    forensicTimeline: filtered.forensicTimeline.map((e) => ({
      ...e,
      relatedFindingIds: eventToFindings.get(e.id) ?? [],
    })),
  };
}

/**
 * Every event that backs a finding — forward links and reverse links alike — that still exists and
 * that the analyst has NOT confirmed benign.
 *
 * Dropping the false-positive events HERE is what makes both readers below correct at once: a
 * finding left with no support at all is not carried, and a finding that is carried never gets a
 * link back to an event the analyst rejected. `applyFalsePositive` cannot do this job — it matches
 * finding titles and IOC values, and an `event` marker is deliberately not one of its cases (the raw
 * event stays in state so un-marking restores it). Without this, an out-of-window finding backed
 * only by rejected events would survive every narrow run and reappear the moment the window widened.
 */
export function supportingEventIds(
  prior: InvestigationState,
  markers: FalsePositiveMarker[],
): Map<string, Set<string>> {
  const benign = falsePositiveEventIds(markers);
  const known = new Set(
    prior.forensicTimeline.filter((e) => !benign.has(e.id.trim().toLowerCase())).map((e) => e.id),
  );
  const byFinding = new Map<string, Set<string>>();
  const add = (findingId: string, eventId: string): void => {
    if (!known.has(eventId)) return; // a dangling id proves nothing about the window
    const set = byFinding.get(findingId) ?? new Set<string>();
    set.add(eventId);
    byFinding.set(findingId, set);
  };
  for (const e of prior.forensicTimeline) for (const fid of e.relatedFindingIds) add(fid, e.id);
  for (const f of prior.findings) for (const eid of f.relatedEventIds ?? []) add(f.id, eid);
  return byFinding;
}

export interface CarryForwardInput {
  /** The correlated pre-call snapshot: the prior findings and the event links that back them. */
  prior: InvestigationState;
  /** Events inside the analyst's window, BEFORE the false-positive filter. */
  inWindowEvents: readonly ForensicEvent[];
  markers: FalsePositiveMarker[];
}

/**
 * Scope is a LENS, not a shredder (#751).
 *
 * `replaceConclusions` builds this run's findings from an EMPTY base, and the backfills only ever
 * look at events inside the analyst's window. Together those two facts made narrowing the window
 * DELETE every deterministic finding a wider earlier run had persisted: the rows were overwritten in
 * SQLite, widening the window again did not bring them back, and a Critical detection the tool had
 * already made simply vanished from the case.
 *
 * So, once this run's finding set is final, re-attach the deterministic findings the PRIOR state
 * held whose supporting events all fall OUTSIDE this run's window — stored exactly as they were,
 * with their event back-links restored. `projectScope` (and its client mirror) then drops them from
 * every view for as long as the narrow window is set, which is the behaviour the analyst asked for,
 * and widening the window brings them straight back.
 *
 * Deliberately narrow:
 *   - MODEL findings are NOT carried. Synthesis replacing its own conclusions is the invariant this
 *     module exists to protect; only the ids the deterministic backfills mint are preserved.
 *   - A finding this run already produced is left alone — same id, and the run's version wins.
 *   - A finding with ANY supporting event in the window is left alone: this run reassessed it.
 *   - `inWindowEvents` is the PRE-false-positive set on purpose. A finding whose events the analyst
 *     confirmed benign was excluded by that filter, not by the window, so it still goes away.
 *   - An event the analyst confirmed benign backs nothing. It is dropped before the window test, so
 *     a finding left with no other support is not carried and never gets a link back to it.
 *   - What is carried still passes through the finding/IOC false-positive filter as well, so no
 *     marker of any kind can be undone here.
 *
 * With no scope set every event is in-window, so nothing is ever carried and this is a no-op.
 *
 * Runs AFTER grading, so a carried finding keeps the confidence and severity it was stored with.
 * Grading grounds findings against the IN-SCOPE events; it would read a deliberately out-of-window
 * finding as ungrounded and cap it a little further on every narrow run.
 */
export function carryOutOfWindowFindings(
  next: InvestigationState,
  input: CarryForwardInput,
): InvestigationState {
  const { prior, inWindowEvents, markers } = input;
  const inWindowIds = new Set(inWindowEvents.map((e) => e.id));
  const alreadyPresent = new Set(next.findings.map((f) => f.id));
  const backing = supportingEventIds(prior, markers);

  const candidates = prior.findings.filter((f) => {
    if (alreadyPresent.has(f.id)) return false;
    if (!isDeterministicFindingId(f.id)) return false;
    const events = backing.get(f.id);
    if (!events?.size) return false; // unlinked: nothing proves it is outside the window
    return [...events].every((id) => !inWindowIds.has(id));
  });
  if (candidates.length === 0) return next;

  const carried = applyFalsePositive({ ...prior, findings: candidates }, markers).findings;
  if (carried.length === 0) return next;

  const relink = new Map<string, string[]>();
  for (const f of carried) {
    for (const eid of backing.get(f.id) ?? []) {
      const arr = relink.get(eid) ?? [];
      arr.push(f.id);
      relink.set(eid, arr);
    }
  }
  return {
    ...next,
    findings: [...next.findings, ...carried],
    forensicTimeline: next.forensicTimeline.map((e) => {
      const add = relink.get(e.id)?.filter((fid) => !e.relatedFindingIds.includes(fid));
      return add?.length ? { ...e, relatedFindingIds: [...e.relatedFindingIds, ...add] } : e;
    }),
  };
}

/**
 * The two heuristic safety nets, in order.
 *
 * A Critical/High artifact row is almost always a finding: any in-scope, non-legitimate
 * high-severity event that synthesis left WITHOUT one gets it auto-created, so a severe detection
 * can never be silently missed. How many had to be added (#74) is a proxy for what the model missed.
 *
 * Log gap analysis (#83): a COMPLETE-silence gap — a window where every source went dark — is the
 * classic signature of cleared logs / a stopped collector, so it is escalated to a finding too. Gaps
 * are derived on read (not persisted); only the complete ones earn a persisted finding, and the
 * finding id is derived from the bounding events, so re-synthesis over the same gap is idempotent.
 *
 * Activity waves: gap analysis alone assumes a silence means MISSING data. When substantial activity
 * sits on both sides of the quiet stretch, the opposite reading is likelier — the host was touched
 * more than once with real dwell time between visits. So wave detection runs FIRST and marks those
 * gaps, both to emit the cadence as its own finding and so the gap findings for those boundaries stop
 * repeating the log-tampering framing for a silence that is already accounted for.
 */
function applyBackfills(
  linked: InvestigationState,
  scopedEvents: ForensicEvent[],
  eligibleIds: Set<string>,
  ts: string,
  prior: InvestigationState,
  markers: FalsePositiveMarker[],
): { state: InvestigationState; highSeverityBackfillCount: number } {
  // The Defender episode finding first (#964): it links the start row it raised to High, so the
  // generic backfill below does not also mint a confidence-100 finding on it.
  const withDefender = backfillDefenderEpisodeFindings(linked, eligibleIds, ts);
  // An f-auto-* finding the analyst dismissed before this run stays dismissed when re-minted (#2092).
  const priorAutoFindings = new Map(
    prior.findings.filter((f) => f.id.startsWith(AUTO_FINDING_ID_PREFIX)).map((f) => [f.id, f] as const),
  );
  // One marked false positive is only filtered from view: new rows must not join it unseen (#4169).
  const live = new Set(applyFalsePositive(prior, markers).findings.map((f) => f.id));
  const markedIds = new Set([...priorAutoFindings.keys()].filter((id) => !live.has(id)));
  // An echoed f-auto-* id keeps the tags its cited events carry, not the model's (#1684). After the
  // backfill, which links the events it reads as uncovered, and before the script-command pass,
  // which reads those tags as coverage and adds its own onto the f-auto finding.
  const backfilled = rederiveAutoFindingTechniques(
    backfillHighSeverityFindings(withDefender, eligibleIds, ts, priorAutoFindings, markedIds),
  );
  const highSeverityBackfillCount = backfilled.findings.length - withDefender.findings.length;
  // Commands in a logged script block that NO finding on the row accounts for (#1531). After the
  // High backfill on purpose: that one links an uncovered High row to a finding carrying the row's
  // own techniques, which this pass then reads as coverage — so a High row keeps its High finding
  // and only a genuine leftover earns the Medium one. Then C2 settings a script block defines that
  // no linked finding names (#1959).
  const withCommands = backfillScriptC2Findings(
    backfillScriptCommandFindings(backfilled, eligibleIds, ts),
    eligibleIds,
    ts,
  );
  const gapOpts = gapOptionsFor(linked);
  const { gaps, pattern } = detectGapsWithWaves(scopedEvents, gapOpts);
  const withWaves = backfillActivityWaveFinding(withCommands, pattern, ts);
  // A renamed host's build history was set aside above (#1503); one Info row says what and why.
  const withHistory = backfillHostHistoryNote(withWaves, gapOpts.hostHistory, ts);
  return {
    state: backfillSilenceGapFindings(withHistory, gaps, ts, gapOpts.maxFindings),
    highSeverityBackfillCount,
  };
}

/**
 * Preserve analyst-pinned questions (synthesis replaces keyQuestions wholesale). Re-reads the LATEST
 * state, not the pre-AI snapshot, so a question added DURING the seconds-long AI call isn't
 * clobbered by this write (read-modify-write race).
 */
async function preservePinnedQuestions(
  ctx: DeltaFoldContext,
  caseId: string,
  gapFilled: InvestigationState,
): Promise<{
  state: InvestigationState;
  latestQuestions: InvestigationQuestion[];
  latest: WatsonItemsSource;
}> {
  // The same read also hands the fold's last step the key questions, findings and steps stored now.
  const stored = await ctx.opts.stateStore.load(caseId);
  const latestQuestions = stored.keyQuestions;
  const latest = watsonItemsOf(stored);
  const pinnedNow = latestQuestions.filter((q) => q.pinned);
  if (!pinnedNow.length) return { state: gapFilled, latestQuestions, latest };
  return {
    state: { ...gapFilled, keyQuestions: mergePinnedQuestions(pinnedNow, gapFilled.keyQuestions) },
    latestQuestions,
    latest,
  };
}

/**
 * Deterministic backstop for the prompt's reanswerBlock instruction: if the model still cited a
 * now-dead finding — whether via a structured relatedFindingIds link or only in the free-text
 * pointer/answer prose (the only signal available for a question predating relatedFindingIds) —
 * force the question back to "unknown", clearing the stale answer. ANY dependency on a rejected
 * finding forces the reset, not just total loss of support: a partial answer that still names a
 * finding the analyst just confirmed is NOT a threat is misleading even when another finding also
 * backs it, and we can't safely guess what the finding-minus-the-FP'd-one answer should say without
 * asking the model again. Shared with the FP-mark route's synchronous cascade
 * (investigation-guidance #12); here it runs as the AUTHORITATIVE recompute (staleReSynth off →
 * clears any interim stale badge), guaranteeing a key question can never keep citing a dead finding.
 *
 * Then the answer-contradiction validator (investigation-guidance #3): a key question whose answer
 * asserts an ABSENCE ("no data exfiltration confirmed") while in-scope events carry the matching
 * ATT&CK techniques is a dangerous false negative — force it to "partial" and cite the contradicting
 * events. Runs AFTER the FP reset so a reset-to-unknown answer isn't re-flagged. Pure + idempotent.
 */
function correctKeyQuestions(
  next: InvestigationState,
  priorState: InvestigationState,
  scopedEvents: ForensicEvent[],
): InvestigationState {
  const reconsidered = reconsiderKeyQuestions(next.keyQuestions, {
    survivingFindingIds: new Set(next.findings.map((f) => f.id)),
    priorFindingIds: priorState.findings.map((f) => f.id), // ids that existed going into this run
  }).questions;
  return { ...next, keyQuestions: flagContradictedAnswers(reconsidered, scopedEvents) };
}

/**
 * Prior-work safety net (investigation-guidance #2): even with the PLAYBOOK PROGRESS prompt block,
 * the model may still echo a nextStep that repeats a COMPLETED task. Deterministically DEMOTE (not
 * drop) any such step to priority "low" with an annotation, requiring a shared host/artifact token so
 * a same-verb different-target step survives. Keeps the top of the next-steps list actionable.
 */
function demoteCompletedSteps(next: InvestigationState, playbookTasks: PlaybookTask[]): InvestigationState {
  if (!playbookTasks.length) return next;
  const doneTitles = playbookTasks.filter((t) => t.status === "done").map((t) => t.title);
  if (!doneTitles.length) return next;
  const { steps, demotedIds } = demoteCompletedNextSteps(next.nextSteps, doneTitles);
  return demotedIds.length ? { ...next, nextSteps: steps } : next;
}

export interface FindingGradeInput {
  next: InvestigationState;
  delta: ReturnType<typeof deltaSchema.parse>;
  surviving: Set<string>;
  eligibleIds: Set<string>;
  sourceTrust: SourceTrustMap;
  kevCatalog: KevCatalog | undefined;
  aliasIndex?: HostAliasIndex;
}

/**
 * Grade the FINAL finding set: ground each finding in its supporting events, roll up corroboration,
 * cap what is uncited or intel-only, and place each one relative to the main attack component.
 *
 * Runs last so it sees the backfills and any accepted second-opinion deltas. Deterministic and
 * idempotent, and — the property that makes it safe to run over model output — it only ever lowers
 * a confidence or a severity. The AI's own relevance verdict can refine a disconnected finding into
 * "a genuine separate issue", but it can never upgrade a rabbit hole into a lead.
 */
export function gradeFindings(input: FindingGradeInput): InvestigationState {
  const { delta, surviving, eligibleIds, sourceTrust, kevCatalog } = input;
  const next = input.next;
  const evidenceGraph = buildEvidenceGraph(next);
  const inScope = next.forensicTimeline.filter((e) => eligibleIds.has(e.id));
  const hostNames = new Set(
    buildAssetGraph(next, undefined, input.aliasIndex)
      .assets.filter((a) => a.type === "host")
      .map((a) => shortHost(a.name)),
  );

  const grounded = groundAndScoreFindings({
    findings: next.findings,
    scopedEvents: inScope,
    iocs: next.iocs,
    graphLinkedEventIds: new Set(evidenceGraph.edges.flatMap((e) => e.eventIds)),
    kevCveIds: collectKevCveIds(inScope, next.iocs, kevCatalog),
    sourceTrust,
    ...(input.aliasIndex ? { aliasIndex: input.aliasIndex } : {}),
  });
  // Intel-verdict gate (investigation-guidance #7): floor an intel-ONLY High/Critical finding (no
  // behavioral corroboration, all its verdict IOCs lone-intel/conflicted) to Medium/≤60 — the
  // northpeak stale-CTI-on-own-server class. Runs after grounding so it sees the corroboration rollup.
  const capped = capIntelOnlyFindings({
    findings: grounded,
    iocs: next.iocs,
    scopedEvents: inScope,
    hostNames,
  });
  const scored = {
    ...next,
    findings: scoreFindingsRelevance({
      findings: capped,
      scopedEvents: inScope,
      graph: evidenceGraph,
      aiRelevanceById: aiRelevanceOf(delta, surviving),
    }),
  };
  // Watson findings are the analyst's, not graded: their fields are restored before the steps pass.
  return addCorroborationSteps(keepWatsonItems(scored, watsonItemsOf(next)), inScope, hostNames);
}

/**
 * KEV-linked confidence signal (issue #61): the CVEs mentioned in-scope (events + IOCs) that match
 * the CISA KEV catalog. Undefined when no catalog is loaded, so the signal is simply never set then.
 */
function collectKevCveIds(
  inScope: ForensicEvent[],
  iocs: InvestigationState["iocs"],
  kevCatalog: KevCatalog | undefined,
): Set<string> | undefined {
  if (!kevCatalog || kevCatalog.size === 0) return undefined;
  const cveIds = new Set<string>();
  // #3597: a Sigma rule's associated CVE counts only when that rule graded the row high/critical.
  for (const e of inScope) eventCveIdsForCorroboration(e).forEach((id) => cveIds.add(id));
  for (const i of iocs) extractCveIds(i.value).forEach((id) => cveIds.add(id));
  return new Set(matchKevEntries([...cveIds], kevCatalog).map((m) => m.cveID));
}

/**
 * Rabbit-hole detection (investigation-guidance #13): the model's per-finding relevance verdict,
 * which refines a graph-DISCONNECTED finding into 'unrelated-but-real' (a genuine separate issue)
 * vs undetermined noise. The deterministic component linkage stays authoritative — this can only
 * explain a disconnected finding, never upgrade a rabbit hole into a lead.
 */
function aiRelevanceOf(
  delta: FindingGradeInput["delta"],
  surviving: Set<string>,
): Map<string, "connected" | "unrelated-but-real" | "undetermined"> {
  return new Map(
    (delta.findings ?? [])
      .filter(
        (f): f is typeof f & { relevance: "connected" | "unrelated-but-real" | "undetermined" } =>
          !!f.relevance && surviving.has(f.id),
      )
      .map((f) => [f.id, f.relevance] as const),
  );
}

/**
 * Auto "corroborate <ioc>" next-steps (investigation-guidance #7, deferred): for every finding the
 * intel gate just floored to intel-only, add a concrete "go get the behavioral evidence" step so the
 * capped lead becomes a directed action, not a dead end. Idempotent ids; prepended so the
 * verification steps sit near the top, skipping any step the model already emitted with the same id.
 */
function addCorroborationSteps(
  next: InvestigationState,
  inScope: ForensicEvent[],
  hostNames: Set<string>,
): InvestigationState {
  const steps = buildIntelCorroborationSteps({
    findings: next.findings,
    iocs: next.iocs,
    scopedEvents: inScope,
    hostNames,
  });
  if (!steps.length) return next;
  const existing = new Set((next.nextSteps ?? []).map((s) => s.id));
  const fresh = steps.filter((s) => !existing.has(s.id));
  return fresh.length ? { ...next, nextSteps: [...fresh, ...(next.nextSteps ?? [])] } : next;
}
