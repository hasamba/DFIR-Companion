import { importStepCards, type ImportSteps } from "./cockpitImportSteps.js";
import { deriveCockpitStory, type CockpitStory } from "./cockpitStory.js";
import type { FindingWorkflow } from "./findingWorkflow.js";
import type { HostAliasIndex, NearDuplicate } from "./hostAlias.js";
import type { Hypothesis } from "./hypothesis.js";
import type { ImportMeta } from "./importMeta.js";
import type { Job } from "./jobRegistry.js";
import type {
  InvestigationState,
  Finding,
  ForensicEvent,
  Severity,
  CollectDirective,
  StepPriority,
} from "./stateTypes.js";
import type { SynthMeta } from "./synthMeta.js";
import type { ContainmentCounts } from "./containment.js";

export type CockpitPhase = "triage" | "active-investigation" | "report-preparation";
export type CockpitCardKind =
  "lead" | "hypothesis" | "step" | "contradiction" | "gap" | "change" | "activity" | "blocker";
export type CockpitAction = "pin" | "unpin" | "dismiss" | "restore" | "defer" | "assign" | "review";

export interface CockpitActionInput {
  action: CockpitAction;
  actor?: string;
  value?: string;
}

export interface CockpitCardDecision {
  cardId: string;
  pinned?: boolean;
  dismissedAt?: string;
  deferredUntil?: string;
  assignee?: string;
  updatedAt: string;
  updatedBy: string;
}

export interface CockpitReview {
  investigatorKey: string;
  investigator: string;
  reviewedAt: string;
}

export interface CockpitActionHistory {
  action: CockpitAction;
  cardId?: string;
  actor: string;
  at: string;
  value?: string;
}

export interface CockpitDecisionState {
  cards: CockpitCardDecision[];
  reviews: CockpitReview[];
  history: CockpitActionHistory[];
}

export interface CockpitTarget {
  panel: string;
  findingId?: string;
  hypothesisId?: string;
  questionId?: string;
  eventId?: string;
  jobId?: string;
}

export interface CockpitCard {
  id: string;
  kind: CockpitCardKind;
  title: string;
  summary: string;
  severity?: Severity;
  confidence?: number;
  occurredAt?: string;
  evidenceIds: string[];
  target: CockpitTarget;
  action?: string;
  pinned?: boolean;
  dismissedAt?: string;
  deferredUntil?: string;
  assignee?: string;
}

export interface CockpitSections {
  leads: CockpitCard[];
  hypotheses: CockpitCard[];
  steps: CockpitCard[];
  contradictions: CockpitCard[];
  gaps: CockpitCard[];
  changes: CockpitCard[];
  activity: CockpitCard[];
  blockers: CockpitCard[];
}

export interface CockpitSnapshot {
  caseId: string;
  investigator: string;
  phase: CockpitPhase;
  generatedAt: string;
  lastReviewedAt: string | null;
  newSinceReview: number;
  sections: CockpitSections;
  parked: CockpitCard[];
  readiness: {
    ready: boolean;
    blockers: CockpitCard[];
  };
  // The "Story so far" strip (#1487): stage chain + two-sentence conclusion, forensic timeline only.
  story: CockpitStory;
  // #3230: analyst-recorded containment counts + recurrence flags. Attached by the route; absent when none.
  containment?: ContainmentCounts;
  // #3239: the latest published handoff as a SHARED baseline beside each analyst's own review mark —
  // the same "since handoff" list the Handoff panel shows (the route computes it). null: none published.
  sinceHandoff: CockpitHandoffBaseline | null;
}

/** Plain shape so the cockpit does not depend on the handoff modules (the route fills it). */
export interface CockpitHandoffBaseline {
  id: string;
  publishedAt: string;
  publishedBy: string;
  count: number;
  items: { kind: string; title: string; detail: string; findingId?: string; reversal?: true }[];
}

export interface CockpitInput {
  state: InvestigationState;
  hypotheses?: readonly Hypothesis[];
  workflows?: readonly FindingWorkflow[];
  pinnedFindingIds?: readonly string[];
  jobs?: readonly Job[];
  importMeta?: ImportMeta;
  // The latest Undo / Redo of an import (#2466, cockpitImportSteps.ts) — both clear importMeta.
  importSteps?: ImportSteps;
  synthMeta?: SynthMeta;
  decisions?: CockpitDecisionState;
  // Host pairs still awaiting a merge decision (analysis/hostDuplicateGate.ts). Optional so every
  // existing caller keeps compiling, and an absent list reads as "nothing pending" — never as
  // "unknown, so warn", which would put a permanent blocker on any caller that doesn't supply it.
  hostDuplicates?: readonly NearDuplicate[];
  // Analyst host merges + fleet links (#2066): the story folds merged spellings into one host.
  hostAliasIndex?: HostAliasIndex;
  // #3469: hosts ruled out of scope (canonical spellings), left out of the story. Absent → none.
  outOfScopeSpellings?: readonly string[];
  story?: CockpitStory; // #3668: the route derives it in slices; absent → derived here in one go
  investigator?: string;
  now?: string;
  sinceHandoff?: CockpitHandoffBaseline | null; // #3239
  // Whether the case holds evidence, judged on the RAW state (#3342). The route passes a state with
  // false-positive events filtered out; a case whose every row is marked still holds evidence.
  evidencePresent?: boolean;
}

interface ScoredCard {
  card: CockpitCard;
  score: number;
}

const EMPTY_DECISIONS: CockpitDecisionState = { cards: [], reviews: [], history: [] };
const SEVERITY_SCORE: Record<Severity, number> = {
  Critical: 500,
  High: 400,
  Medium: 300,
  Low: 200,
  Info: 100,
};
const SEVERITIES = new Set<string>(Object.keys(SEVERITY_SCORE));
// How many playbook steps the "Next recommended step" group shows (#1424). The full list lives in
// the Playbook panel; the cockpit shows only what to do first.
const NEXT_STEP_LIMIT = 3;
const STEP_SEVERITY: Record<StepPriority, Severity> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

function cleanIdentity(value: unknown): string {
  return (
    String(value ?? "")
      .trim()
      .slice(0, 120) || "analyst"
  );
}

function identityKey(value: unknown): string {
  return cleanIdentity(value).toLowerCase();
}

function normalizeSeverity(value: unknown): Severity {
  const severity = String(value ?? "");
  return SEVERITIES.has(severity) ? (severity as Severity) : "Info";
}

function isAfter(value: string | undefined, threshold: string | null): boolean {
  if (!value) return false;
  const time = Date.parse(value);
  const floor = threshold ? Date.parse(threshold) : 0;
  return Number.isFinite(time) && time > (Number.isFinite(floor) ? floor : 0);
}

// #3547: finding id -> ids of the events citing it, in timeline order, built once per timeline
// rather than scanning every event for every finding. Same ids and order as the per-finding filter.
const citingEvents = new WeakMap<readonly ForensicEvent[], Map<string, string[]>>();

function citingEventIds(timeline: readonly ForensicEvent[], findingId: string): readonly string[] {
  let index = citingEvents.get(timeline);
  if (!index) {
    index = new Map();
    for (const event of timeline)
      for (const id of new Set(event.relatedFindingIds)) {
        const ids = index.get(id);
        if (ids) ids.push(event.id);
        else index.set(id, [event.id]);
      }
    citingEvents.set(timeline, index);
  }
  return index.get(findingId) ?? [];
}

function evidenceForFinding(state: InvestigationState, finding: Finding): string[] {
  const direct = finding.relatedEventIds ?? [];
  const reverse = citingEventIds(state.forensicTimeline, finding.id);
  return [...new Set([...direct, ...reverse])];
}

function leadCards(input: CockpitInput): ScoredCard[] {
  const workflowByFinding = new Map((input.workflows ?? []).map((item) => [item.findingId, item]));
  const pinned = new Set(input.pinnedFindingIds ?? []);
  const findings: ScoredCard[] = input.state.findings
    .filter((finding) => finding.status !== "dismissed" && finding.relevance !== "unrelated-but-real")
    .map((finding) => {
      const evidenceIds = evidenceForFinding(input.state, finding);
      const workflow = workflowByFinding.get(finding.id);
      return {
        score:
          SEVERITY_SCORE[finding.severity] +
          (finding.confidence ?? 0) +
          (finding.status === "confirmed" ? 20 : 0) +
          (finding.ungrounded ? -80 : 0) +
          (finding.relevance === "disconnected" ? -50 : 0),
        card: {
          id: `lead:finding:${finding.id}`,
          kind: "lead",
          title: finding.title,
          summary: finding.description,
          severity: finding.severity,
          ...(finding.confidence !== undefined ? { confidence: finding.confidence } : {}),
          occurredAt: finding.lastUpdated,
          evidenceIds,
          target: {
            panel: "findings",
            findingId: finding.id,
            ...(evidenceIds[0] ? { eventId: evidenceIds[0] } : {}),
          },
          ...(pinned.has(finding.id) ? { pinned: true } : {}),
          ...(workflow?.assignee ? { assignee: workflow.assignee } : {}),
        },
      };
    });
  const hypotheses: ScoredCard[] = (input.hypotheses ?? [])
    .filter((item) => item.status === "open" || item.status === "unknown")
    .map((item) => ({
      score: 275 + item.relatedEventIds.length * 5 - (item.exhausted ? 100 : 0),
      card: {
        id: `lead:hypothesis:${item.id}`,
        kind: "lead",
        title: item.title,
        summary:
          item.expectedOutcome || item.description || "Test this open hypothesis against the evidence.",
        severity: "Medium",
        occurredAt: item.updatedAt,
        evidenceIds: [...item.relatedEventIds],
        target: {
          panel: "hypotheses",
          hypothesisId: item.id,
          ...(item.relatedEventIds[0] ? { eventId: item.relatedEventIds[0] } : {}),
        },
        ...(item.assignee ? { assignee: item.assignee } : {}),
      },
    }));
  return [...findings, ...hypotheses].sort((a, b) => b.score - a.score || a.card.id.localeCompare(b.card.id));
}

function hypothesisCards(hypotheses: readonly Hypothesis[]): CockpitCard[] {
  return hypotheses
    .filter((item) => item.status === "open" || item.status === "unknown" || item.needsReview)
    .map((item) => {
      const history = item.statusHistory ?? [];
      const previous = history.length > 1 ? history[history.length - 2].status : "";
      const change =
        previous && previous !== item.status ? ` Status changed from ${previous} to ${item.status}.` : "";
      return {
        id: `hypothesis:${item.id}`,
        kind: "hypothesis",
        title: item.title,
        summary: `${item.expectedOutcome || item.description || "No expected outcome recorded."}${change}`,
        severity: item.needsReview ? "High" : "Medium",
        occurredAt: item.updatedAt,
        evidenceIds: [...item.relatedEventIds],
        target: {
          panel: "hypotheses",
          hypothesisId: item.id,
          ...(item.relatedEventIds[0] ? { eventId: item.relatedEventIds[0] } : {}),
        },
        ...(item.assignee ? { assignee: item.assignee } : {}),
      } satisfies CockpitCard;
    });
}

// The synthesis's recommended next steps (state.nextSteps, the Playbook), ranked critical-first
// (#1424). A step a rejected finding made stale is hidden until the re-synthesis rewrites the list;
// showing it would recommend work the analyst just refuted. Evidence and the finding jump come
// from the first finding the step advances, so the card lands on the same event the lead does.
function stepCards(state: InvestigationState): CockpitCard[] {
  const findingById = new Map(state.findings.map((finding) => [finding.id, finding]));
  return state.nextSteps
    .filter((step) => !step.staleReSynth)
    .map((step): CockpitCard => {
      const finding = (step.relatedFindingIds ?? []).map((id) => findingById.get(id)).find(Boolean);
      const evidenceIds = finding ? evidenceForFinding(state, finding) : [];
      return {
        id: `step:${step.id}`,
        kind: "step",
        title: step.action,
        summary: step.rationale,
        severity: STEP_SEVERITY[step.priority] ?? "Medium",
        evidenceIds,
        target: {
          panel: "playbook",
          ...(finding ? { findingId: finding.id } : {}),
          ...(evidenceIds[0] ? { eventId: evidenceIds[0] } : {}),
        },
        action: collectionAction(step.collect, step.pointer),
      };
    });
}

function contradictionCards(input: CockpitInput): CockpitCard[] {
  const questionCards = input.state.keyQuestions
    .filter((question) => question.contradicted?.eventIds.length)
    .map((question) => ({
      id: `contradiction:question:${question.id}`,
      kind: "contradiction" as const,
      title: question.question,
      summary: `The current answer conflicts with timeline evidence carrying ${question.contradicted!.techniques.join(", ")}.`,
      severity: "High" as const,
      evidenceIds: [...question.contradicted!.eventIds],
      target: {
        panel: "questions",
        questionId: question.id,
        eventId: question.contradicted!.eventIds[0],
      },
    }));
  const hypothesisContradictions = (input.hypotheses ?? [])
    .filter((item) => item.contradictingEventIds.length > 0)
    .map((item) => ({
      id: `contradiction:hypothesis:${item.id}`,
      kind: "contradiction" as const,
      title: `Evidence weakens: ${item.title}`,
      summary: `${item.contradictingEventIds.length} event${item.contradictingEventIds.length === 1 ? "" : "s"} conflict with this explanation.`,
      severity: "High" as const,
      evidenceIds: [...item.contradictingEventIds],
      target: {
        panel: "hypotheses",
        hypothesisId: item.id,
        eventId: item.contradictingEventIds[0],
      },
    }));
  const uncertainties = input.state.uncertainties
    .filter((item) => item.status !== "confirmed")
    .map((item, index) => ({
      id: `contradiction:uncertainty:${index}`,
      kind: "contradiction" as const,
      title: `${item.topic} remains ${item.status}`,
      summary: item.basis || item.gap || "The case does not yet support a firm conclusion.",
      severity:
        item.status === "speculated" || item.status === "unknown" ? ("High" as const) : ("Medium" as const),
      evidenceIds: [],
      target: { panel: "uncertainties" },
    }));
  return [...questionCards, ...hypothesisContradictions, ...uncertainties];
}

function collectionAction(collect: CollectDirective | undefined, fallback: string): string {
  if (!collect) return fallback;
  const what = collect.artifact || collect.logSource || "the missing evidence";
  const where = collect.host ? ` from ${collect.host}` : "";
  const outcome = collect.expectedOutcome ? ` — ${collect.expectedOutcome}` : "";
  return `Collect ${what}${where}${outcome}`;
}

function stateHasEvidence(state: InvestigationState): boolean {
  return state.forensicTimeline.length > 0 || state.timeline.length > 0;
}

function gapCards(state: InvestigationState, hasEvidence: boolean): CockpitCard[] {
  if (!hasEvidence && state.findings.length === 0 && state.iocs.length === 0) {
    return [
      {
        id: "gap:import-evidence",
        kind: "gap",
        title: "Import the first evidence",
        summary: "This case has no events, findings, or IOCs yet.",
        severity: "High",
        evidenceIds: [],
        target: { panel: "import" },
        action: "Import evidence",
      },
    ];
  }
  const questions = state.keyQuestions
    .filter((question) => question.status !== "answered" && question.status !== "unanswerable")
    .map((question) => ({
      id: `gap:question:${question.id}`,
      kind: "gap" as const,
      title: question.question,
      summary: question.answer || "This key question is not answered by the current evidence.",
      severity: question.status === "unknown" ? ("High" as const) : ("Medium" as const),
      evidenceIds: question.contradicted?.eventIds ? [...question.contradicted.eventIds] : [],
      target: { panel: "questions", questionId: question.id },
      action: collectionAction(
        question.collect,
        question.pointer || "Review the key question and collect the missing source.",
      ),
    }));
  const uncertainties = state.uncertainties
    .filter((item) => item.status !== "confirmed" && item.gap)
    .map((item, index) => ({
      id: `gap:uncertainty:${index}`,
      kind: "gap" as const,
      title: `Resolve ${item.topic}`,
      summary: item.basis || "The current assessment is not confirmed.",
      severity: "Medium" as const,
      evidenceIds: [],
      target: { panel: "uncertainties" },
      action: item.gap,
    }));
  const nextSteps = state.nextSteps
    .filter((step) => step.collect)
    .map((step) => ({
      id: `gap:next-step:${step.id}`,
      kind: "gap" as const,
      title: step.action,
      summary: step.rationale,
      severity:
        step.priority === "critical"
          ? ("Critical" as const)
          : step.priority === "high"
            ? ("High" as const)
            : ("Medium" as const),
      evidenceIds: [],
      target: { panel: "playbook" },
      action: collectionAction(step.collect, step.pointer),
    }));
  return [...questions, ...uncertainties, ...nextSteps];
}

/**
 * What the super-timeline's cap dropped to make room for this import (#1535), as one clause on the
 * import card. An Info row lives only in that store, so an evicted row has left the case — the
 * analyst is told, not left to find out. "Earlier-imported", never "older": eviction age is
 * insertion order, deliberately independent of event time (superTimelineStore.ts "Retention"). The
 * event-time span is a span, not a window — nothing says every row inside it went.
 */
function capDropped(meta: ImportMeta): string {
  const evicted = meta.superTimelineEvicted;
  if (!evicted?.count) return "";
  const rows = `${evicted.count} earlier-imported raw row${evicted.count === 1 ? "" : "s"}`;
  const aside = evicted.setAside ? `, ${evicted.setAside} of them set aside by a rule` : "";
  const span = evicted.from && evicted.to ? `, spanning ${evicted.from} – ${evicted.to}` : "";
  return ` · super-timeline cap dropped ${rows}${aside}${span}`;
}

function changeCards(input: CockpitInput, lastReviewedAt: string | null): CockpitCard[] {
  const cards: CockpitCard[] = [];
  for (const finding of input.state.findings) {
    if (!isAfter(finding.lastUpdated, lastReviewedAt)) continue;
    const evidenceIds = evidenceForFinding(input.state, finding);
    cards.push({
      id: `change:finding:${finding.id}`,
      kind: "change",
      title: `Finding updated: ${finding.title}`,
      summary: finding.description,
      severity: finding.severity,
      confidence: finding.confidence,
      occurredAt: finding.lastUpdated,
      evidenceIds,
      target: {
        panel: "findings",
        findingId: finding.id,
        ...(evidenceIds[0] ? { eventId: evidenceIds[0] } : {}),
      },
    });
  }
  if (input.importMeta && isAfter(input.importMeta.lastImportedAt, lastReviewedAt)) {
    const meta = input.importMeta;
    const forensicCount = meta.addedCount;
    const hasSuperTimelineCount = meta.superTimelineAddedCount !== undefined;
    const superTimelineCount = meta.superTimelineAddedCount ?? 0;
    const importCountTitle = hasSuperTimelineCount
      ? `${forensicCount} forensic event${forensicCount === 1 ? "" : "s"} · ${superTimelineCount} super-timeline event${superTimelineCount === 1 ? "" : "s"}`
      : `${forensicCount} forensic event${forensicCount === 1 ? "" : "s"} · super-timeline count unavailable`;
    cards.push({
      id: `change:import:${meta.lastImportedAt}`,
      kind: "change",
      title: `Import added ${importCountTitle}`,
      // Name the SOURCE first — the hunt or bundle the analyst launched. `lastImportFile` is one
      // evidence file, and a Velociraptor hunt writes dozens; showing the last of them made a full
      // super-timeline triage read as a lone EVTX import and get attributed to the wrong hunt.
      summary: `${meta.lastImportKind || "Evidence"} · ${meta.lastImportSource || meta.lastImportFile || "latest import"}${capDropped(meta)}`,
      severity: forensicCount > 0 || superTimelineCount > 0 ? "Medium" : "Low",
      occurredAt: meta.lastImportedAt,
      evidenceIds: [],
      target: {
        panel: forensicCount > 0 ? "timeline" : superTimelineCount > 0 ? "super-timeline" : "timeline",
      },
    });
  }
  cards.push(...importStepCards(input.importSteps, (at) => isAfter(at, lastReviewedAt)));
  if (input.synthMeta && isAfter(input.synthMeta.lastSynthesizedAt, lastReviewedAt)) {
    for (const changed of input.synthMeta.lastDiff?.severityChanged ?? []) {
      cards.push({
        id: `change:severity:${changed.title}`,
        kind: "change",
        title: `Severity changed: ${changed.title}`,
        summary: `${changed.from} → ${changed.to}`,
        severity: normalizeSeverity(changed.to),
        occurredAt: input.synthMeta.lastSynthesizedAt,
        evidenceIds: [],
        target: { panel: "findings" },
      });
    }
  }
  return cards
    .sort((a, b) => String(b.occurredAt).localeCompare(String(a.occurredAt)) || a.id.localeCompare(b.id))
    .slice(0, 8);
}

function activityCards(jobs: readonly Job[]): CockpitCard[] {
  return jobs
    .filter(
      (job) =>
        job.status === "running" ||
        job.status === "queued" ||
        job.status === "failed" ||
        job.status === "interrupted",
    )
    .map((job) => {
      const needsAttention = job.status === "failed" || job.status === "interrupted";
      return {
        id: `activity:job:${job.id}`,
        kind: "activity" as const,
        title: needsAttention ? `${job.kind} ${job.status}` : `${job.kind} is ${job.status}`,
        // Running-job detail is high-frequency progress. Keep the decision cockpit stable and
        // leave those live numbers to Background Jobs; failures still surface their explanation.
        summary: needsAttention
          ? job.error || job.detail || job.label || "Background work needs attention."
          : job.label || "Background work is in progress.",
        severity: needsAttention ? ("High" as const) : ("Medium" as const),
        occurredAt: job.endedAt || job.startedAt,
        evidenceIds: [],
        target: { panel: "jobs", jobId: job.id },
      };
    })
    .sort((a, b) => String(b.occurredAt).localeCompare(String(a.occurredAt)))
    .slice(0, 6);
}

function blockerCards(
  state: InvestigationState,
  jobs: readonly Job[],
  hostDuplicates: readonly NearDuplicate[],
  hasEvidence: boolean,
): CockpitCard[] {
  const cards: CockpitCard[] = [];
  // FIRST, and Critical: this one is not "the report isn't finished yet", it is "the pipeline is
  // stopped". Until it clears, synthesis cannot run at all, so every other blocker below is
  // downstream of it. The card is also the cockpit's only route to the merge buttons — the failed
  // synthesis job it used to leave behind pointed at Background Jobs, which cannot merge anything.
  if (hostDuplicates.length > 0) {
    const named = hostDuplicates
      .slice(0, 2)
      .map((pair) => `${pair.other} and ${pair.canonical}`)
      .join("; ");
    const rest = hostDuplicates.length - Math.min(2, hostDuplicates.length);
    cards.push({
      id: "blocker:host-duplicates",
      kind: "blocker",
      title: `${hostDuplicates.length} host${hostDuplicates.length === 1 ? "" : "s"} may be listed under more than one name`,
      summary:
        `AI analysis is on hold: ${named}${rest > 0 ? `, and ${rest} more` : ""}. ` +
        "Until you decide, the AI would treat one machine as two — splitting its evidence and its timeline.",
      severity: "Critical",
      evidenceIds: [],
      target: { panel: "host-duplicates" },
      action: "Resolve duplicate hosts",
    });
  }
  if (!hasEvidence) {
    cards.push({
      id: "blocker:no-evidence",
      kind: "blocker",
      title: "No evidence has been imported",
      summary: "A report cannot be grounded until the case contains evidence.",
      severity: "Critical",
      evidenceIds: [],
      target: { panel: "import" },
      action: "Import evidence",
    });
  }
  if (state.findings.length === 0) {
    cards.push({
      id: "blocker:no-findings",
      kind: "blocker",
      title: "No findings have been established",
      summary: hasEvidence
        ? "Synthesize or manually assess the imported evidence."
        : "Import and assess evidence first.",
      severity: "High",
      evidenceIds: [],
      target: { panel: hasEvidence ? "findings" : "import" },
    });
  }
  const untriaged = state.findings.filter((finding) => finding.status === "open");
  if (untriaged.length > 0) {
    const highImpact = untriaged.filter(
      (finding) => finding.severity === "Critical" || finding.severity === "High",
    );
    cards.push({
      id: "blocker:untriaged-high",
      kind: "blocker",
      title:
        highImpact.length > 0
          ? `${highImpact.length} high-impact finding${highImpact.length === 1 ? "" : "s"} still open`
          : `${untriaged.length} finding${untriaged.length === 1 ? "" : "s"} still open`,
      summary: "Confirm or dismiss open findings before treating the report as ready.",
      severity: highImpact.length > 0 ? "High" : "Medium",
      evidenceIds: untriaged.flatMap((finding) => finding.relatedEventIds ?? []).slice(0, 20),
      target: { panel: "findings", findingId: untriaged[0].id },
    });
  }
  const unanswered = state.keyQuestions.filter(
    (question) =>
      (question.status !== "answered" && question.status !== "unanswerable") || question.contradicted,
  );
  if (unanswered.length > 0) {
    cards.push({
      id: "blocker:questions",
      kind: "blocker",
      title: `${unanswered.length} key question${unanswered.length === 1 ? "" : "s"} unresolved`,
      summary: "Resolve partial, unknown, or contradicted answers before finalizing conclusions.",
      severity: "High",
      evidenceIds: unanswered.flatMap((question) => question.contradicted?.eventIds ?? []).slice(0, 20),
      target: { panel: "questions", questionId: unanswered[0].id },
    });
  }
  if (!state.lastSummary.trim()) {
    cards.push({
      id: "blocker:no-summary",
      kind: "blocker",
      title: "Investigation summary is missing",
      summary: "Record the current conclusion before report generation.",
      severity: "Medium",
      evidenceIds: [],
      target: { panel: "summary" },
    });
  }
  if (!state.attackerPath.trim()) {
    cards.push({
      id: "blocker:no-attack-path",
      kind: "blocker",
      title: "Attack path is missing",
      summary: "Document the evidenced sequence of attacker activity.",
      severity: "Medium",
      evidenceIds: [],
      target: { panel: "attack-path" },
    });
  }
  const running = jobs.filter((job) => job.status === "running" || job.status === "queued");
  if (running.length > 0) {
    cards.push({
      id: "blocker:running-jobs",
      kind: "blocker",
      title: `${running.length} analysis or import job${running.length === 1 ? "" : "s"} still running`,
      summary: "Wait for in-flight work before freezing report conclusions.",
      severity: "Medium",
      evidenceIds: [],
      target: { panel: "jobs", jobId: running[0].id },
    });
  }
  return cards;
}

function applyDecision(card: CockpitCard, decisions: CockpitDecisionState, input: CockpitInput): CockpitCard {
  const decision = decisions.cards.find((item) => item.cardId === card.id);
  if (!decision) return card;
  const findingOwnsPin = Boolean(card.target.findingId && input.pinnedFindingIds !== undefined);
  const ownerIsAuthoritative = Boolean(
    (card.target.findingId && input.workflows !== undefined) ||
    (card.target.hypothesisId && input.hypotheses !== undefined),
  );
  return {
    ...card,
    ...(!findingOwnsPin && decision.pinned !== undefined ? { pinned: decision.pinned } : {}),
    ...(decision.dismissedAt ? { dismissedAt: decision.dismissedAt } : {}),
    ...(decision.deferredUntil ? { deferredUntil: decision.deferredUntil } : {}),
    ...(!ownerIsAuthoritative && decision.assignee ? { assignee: decision.assignee } : {}),
  };
}

function isParked(card: CockpitCard, now: string): boolean {
  if (card.dismissedAt) return true;
  return Boolean(card.deferredUntil && Date.parse(card.deferredUntil) > Date.parse(now));
}

function prioritize(cards: readonly CockpitCard[]): CockpitCard[] {
  return [...cards].sort(
    (a, b) =>
      Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)) ||
      SEVERITY_SCORE[b.severity ?? "Info"] - SEVERITY_SCORE[a.severity ?? "Info"] ||
      a.id.localeCompare(b.id),
  );
}

export function deriveCockpit(input: CockpitInput): CockpitSnapshot {
  const now = input.now ?? new Date().toISOString();
  const investigator = cleanIdentity(input.investigator);
  const decisions = input.decisions ?? EMPTY_DECISIONS;
  const review = decisions.reviews.find((item) => item.investigatorKey === identityKey(investigator));
  const lastReviewedAt = review?.reviewedAt ?? null;
  const hasEvidence = input.evidencePresent ?? stateHasEvidence(input.state);
  const blockers = blockerCards(input.state, input.jobs ?? [], input.hostDuplicates ?? [], hasEvidence);
  const leads = leadCards(input).map((item) => item.card);
  const raw: CockpitSections = {
    leads,
    hypotheses: hypothesisCards(input.hypotheses ?? []),
    steps: stepCards(input.state),
    contradictions: contradictionCards(input),
    gaps: gapCards(input.state, hasEvidence),
    changes: changeCards(input, lastReviewedAt),
    activity: activityCards(input.jobs ?? []),
    blockers,
  };
  const parked: CockpitCard[] = [];
  const sectionEntries = Object.entries(raw) as [keyof CockpitSections, CockpitCard[]][];
  const sections = Object.fromEntries(
    sectionEntries.map(([key, cards]) => {
      const decorated = cards.map((card) => applyDecision(card, decisions, input));
      parked.push(...decorated.filter((card) => isParked(card, now)));
      const active = prioritize(decorated.filter((card) => !isParked(card, now)));
      const limit = key === "leads" ? 3 : key === "steps" ? NEXT_STEP_LIMIT : active.length;
      return [key, active.slice(0, limit)];
    }),
  ) as unknown as CockpitSections;
  const readinessReady = blockers.length === 0;
  const phase: CockpitPhase =
    !hasEvidence || input.state.findings.length === 0
      ? "triage"
      : readinessReady
        ? "report-preparation"
        : "active-investigation";
  return {
    caseId: input.state.caseId,
    investigator,
    phase,
    generatedAt: now,
    lastReviewedAt,
    newSinceReview: sections.changes.length,
    sections,
    parked: prioritize(parked),
    readiness: { ready: readinessReady, blockers: sections.blockers },
    story:
      input.story ??
      deriveCockpitStory(
        input.state,
        input.synthMeta,
        input.hostAliasIndex,
        input.outOfScopeSpellings ? new Set(input.outOfScopeSpellings) : undefined,
      ),
    sinceHandoff: input.sinceHandoff ?? null,
  };
}
