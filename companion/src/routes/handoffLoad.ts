import { hasScope, ScopeStore } from "../analysis/scope.js";
import { projectScope } from "../analysis/scopeProject.js";
import { buildHandoffBrief, type HandoffBrief } from "../analysis/handoffBrief.js";
import { applyFalsePositive, FalsePositiveStore } from "../analysis/falsePositive.js";
import {
  baselineFindings,
  baselineQuestions,
  diffSinceHandoff,
  type BaselineCollection,
  type HandoffBaseline,
  type SinceHandoff,
} from "../analysis/handoffCheckpoint.js";
import {
  arrivedCollections,
  inMemoryRowReader,
  unsatisfiedCollections,
  type CollectRowReader,
} from "../analysis/handoffCollections.js";
import type { HandoffCheckpoint } from "../analysis/handoffCheckpointStore.js";
import { withAnalystOutcomes, type FindingOutcome } from "../analysis/findingOutcome.js";
import { loadDistinctBareHosts } from "../analysis/hostDuplicateDismissals.js";
import { deployedFingerprints, vqlFingerprint } from "../analysis/huntOutcomes.js";
import { isOpenTask, selectFreshHunts, type PlaybookHuntSuggestion } from "../analysis/playbookHunt.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import type { StateStore } from "../analysis/stateStore.js";
import { fingerprintStoreFor, launchFingerprints } from "../analysis/ai/watson/velo/fingerprintIndex.js";
import type { RouteContext } from "./context.js";
import { handoffContainmentOf } from "../analysis/containment.js";
import { loadContainmentSummary } from "../analysis/containmentLoad.js";
import { containmentSources } from "./containment.js";
import type { HandoffExtras } from "../analysis/handoffBrief.js";

// The reads behind the Handoff Brief, a published checkpoint and its "since handoff" list (#3239).
// Kept apart from routes/handoff.ts so the cockpit route can compute the same list.

type NotebookRow = { id: string; timestamp: string; text: string; type: string; author?: string };

export interface HandoffCase {
  state: InvestigationState; // false-positive marks applied (the brief)
  /**
   * What the "since handoff" comparison reads: every finding, the analyst's outcome statements
   * applied, and a finding marked false positive kept AS DISMISSED — so a dismissal reads as a status
   * change, never as "finding no longer in the case".
   */
  compare: InvestigationState;
  notebook?: NotebookRow[];
  hypotheses?: { title: string; status: string }[];
  workflow?: { findingId: string; assignee: string; status: string | null }[];
  importMeta?: {
    lastImportedAt: string;
    lastImportKind: string;
    lastImportFile: string;
    lastImportSource: string;
  } | null;
  markers: Awaited<ReturnType<FalsePositiveStore["peek"]>>;
  distinct?: Set<string>;
  /** #3230: analyst-recorded containment, counts + latest rows (frozen into a checkpoint too). */
  containment?: NonNullable<HandoffExtras["containment"]>;
}

/** The forensic rows of one stored host spelling at a time — never the whole timeline, never the super-timeline. */
export function forensicRowReader(stateStore: StateStore, caseId: string): CollectRowReader {
  return {
    hosts: () => stateStore.forensicHostsInOrder(caseId),
    rows: (host) => stateStore.forensicTimelineBatches(caseId, { host, includeTotal: false }),
  };
}

/**
 * The overview without the findings and indicators that only out-of-scope evidence backs. Which
 * those are is in the forensic rows, so they are read, and only when a scope is set.
 */
async function inScope(
  ctx: RouteContext,
  caseId: string,
  overview: InvestigationState,
): Promise<InvestigationState> {
  const scope = await new ScopeStore(ctx.store).load(caseId);
  if (!hasScope(scope)) return overview;
  const { findings, iocs } = projectScope(await ctx.options.stateStore!.load(caseId), scope);
  return { ...overview, findings, iocs };
}

/** The overview (no forensic timeline, #2127) plus the side stores the brief reads. */
export async function loadHandoffCase(ctx: RouteContext, caseId: string): Promise<HandoffCase> {
  const { options, store } = ctx;
  const [state, notebook, hypotheses, workflow, importMeta, markers, distinct, outcomes] = await Promise.all([
    options.stateStore!.loadOverview(caseId),
    options.notebookStore?.load(caseId),
    options.hypothesisStore?.load(caseId),
    options.findingWorkflowStore?.load(caseId),
    options.importMetaStore?.load(caseId),
    new FalsePositiveStore(store).peek(caseId), // a read: never the legacy marker migration's write
    loadDistinctBareHosts(options.hostDuplicateDismissalStore, caseId),
    options.findingOutcomeStore?.load(caseId) ?? Promise.resolve([]),
  ]);
  // #3230: no state passed — counts and states, no recurrence read (as the brief route always did).
  const containment = handoffContainmentOf(await loadContainmentSummary(containmentSources(ctx), caseId));
  return {
    ...(containment ? { containment } : {}),
    // #3233: a finding marked false positive is a dismissal, not open work.
    state: applyFalsePositive(await inScope(ctx, caseId, state), markers),
    compare: comparableState(state, markers, outcomes),
    ...(notebook ? { notebook } : {}),
    ...(hypotheses ? { hypotheses } : {}),
    ...(workflow ? { workflow } : {}),
    ...(importMeta ? { importMeta } : {}),
    markers,
    ...(distinct ? { distinct } : {}),
  };
}

/** See HandoffCase.compare. Pure: returns a new state. */
export function comparableState(
  state: InvestigationState,
  markers: HandoffCase["markers"],
  outcomes: readonly FindingOutcome[],
): InvestigationState {
  const withOutcomes = withAnalystOutcomes(state, outcomes);
  const kept = new Set(applyFalsePositive(withOutcomes, markers).findings.map((f) => f.id));
  return {
    ...withOutcomes,
    findings: withOutcomes.findings.map((f) => (kept.has(f.id) ? f : { ...f, status: "dismissed" as const })),
  };
}

/**
 * Persisted Velociraptor hunt suggestions for OPEN playbook tasks that were never deployed. Fleet
 * suggestions (#57) are never persisted and language (KQL/CQL) hunts are copy-only, so neither can
 * be listed. Host-aware: a single-host suggestion counts as deployed only when that host's key (or a
 * fleet run of the same query) is in the launch index; the VQL-only outcome ledger counts for fleet.
 */
export async function huntsNotDeployed(
  ctx: RouteContext,
  caseId: string,
): Promise<PlaybookHuntSuggestion[] | undefined> {
  const { options, store } = ctx;
  if (!options.playbookHuntStore || !options.playbookStore) return undefined;
  const [tasks, persisted, outcomes, index] = await Promise.all([
    options.playbookStore.load(caseId),
    options.playbookHuntStore.load(caseId),
    options.huntOutcomeStore?.load(caseId) ?? Promise.resolve([]),
    fingerprintStoreFor(store).load(caseId),
  ]);
  const fresh = selectFreshHunts(persisted, tasks.filter(isOpenTask)).suggestions; // read-only: never written back
  const ledger = deployedFingerprints(outcomes);
  const inIndex = (keys: string[]): boolean => keys.some((k) => index.has(k));
  const deployed = (s: PlaybookHuntSuggestion): boolean =>
    inIndex(launchFingerprints(s.vql)) ||
    (s.mode === "collection" && s.targetHost
      ? inIndex(launchFingerprints(s.vql, s.targetHost))
      : ledger.has(vqlFingerprint(s.vql)));
  return fresh.filter((s) => !deployed(s));
}

export interface BriefInputs {
  collections?: BaselineCollection[];
  hunts?: PlaybookHuntSuggestion[];
  /** #3239 publish: the note being published, shown as the latest handoff note of the frozen brief. */
  publishing?: { note: string; author: string; at: string };
}

export function briefOf(hc: HandoffCase, inputs: BriefInputs): HandoffBrief {
  const notebook = [
    ...(hc.notebook ?? []),
    ...(inputs.publishing?.note
      ? [
          {
            id: "publishing",
            timestamp: inputs.publishing.at,
            text: inputs.publishing.note,
            type: "handoff",
            author: inputs.publishing.author,
          },
        ]
      : []),
  ];
  const brief = buildHandoffBrief(hc.state, {
    ...(hc.notebook || inputs.publishing?.note ? { notebook } : {}),
    ...(hc.hypotheses ? { hypotheses: hc.hypotheses } : {}),
    ...(hc.workflow ? { workflow: hc.workflow } : {}),
    ...(hc.importMeta ? { importMeta: hc.importMeta } : {}),
    falsePositives: hc.markers,
    ...(hc.containment ? { containment: hc.containment } : {}),
    ...(inputs.collections ? { collections: inputs.collections } : {}),
    ...(inputs.hunts ? { hunts: inputs.hunts } : {}),
  });
  return inputs.publishing ? { ...brief, generatedAt: inputs.publishing.at } : brief;
}

/** The brief inputs read beyond the overview: open collection requests and undeployed hunts. */
export async function openWorkInputs(
  ctx: RouteContext,
  caseId: string,
  hc: HandoffCase,
  signal?: AbortSignal,
): Promise<Pick<BriefInputs, "collections" | "hunts">> {
  const stateStore = ctx.options.stateStore!;
  const [collections, hunts] = await Promise.all([
    unsatisfiedCollections(hc.state, forensicRowReader(stateStore, caseId), hc.distinct, signal),
    huntsNotDeployed(ctx, caseId).catch(() => undefined), // a hunt-store hiccup never breaks the brief
  ]);
  return { collections, ...(hunts ? { hunts } : {}) };
}

export function baselineOf(hc: HandoffCase, collections: BaselineCollection[]): HandoffBaseline {
  return {
    findings: baselineFindings(hc.compare, hc.workflow),
    questions: baselineQuestions(hc.state),
    collections,
    lastImportedAt: hc.importMeta?.lastImportedAt ?? "",
  };
}

/** The live "since handoff" list for a checkpoint, against the case as it stands. */
export async function sinceHandoffOf(
  checkpoint: Pick<HandoffCheckpoint, "baseline">,
  current: Pick<HandoffCase, "state" | "compare" | "workflow" | "importMeta" | "distinct">,
  reader: CollectRowReader,
  signal?: AbortSignal,
): Promise<SinceHandoff> {
  const arrived = await arrivedCollections(checkpoint.baseline.collections, reader, current.distinct, signal);
  return diffSinceHandoff(
    checkpoint.baseline,
    {
      findings: baselineFindings(current.compare, current.workflow),
      questions: baselineQuestions(current.state),
      lastImportedAt: current.importMeta?.lastImportedAt ?? "",
    },
    arrived,
  );
}

/** The cockpit's shared baseline (#3239): the latest checkpoint and what changed since it, or null. */
export interface CockpitHandoffSummary {
  id: string;
  publishedAt: string;
  publishedBy: string;
  count: number;
  items: SinceHandoff["items"];
}

const COCKPIT_SINCE_ITEMS = 8;

/**
 * The same list the Handoff panel shows for the latest checkpoint, computed over the state the
 * cockpit already holds in memory (whole forensic timeline loaded — no second read). Fail-quiet: a
 * broken checkpoint file never takes the cockpit down.
 */
export async function cockpitSinceHandoff(
  ctx: RouteContext,
  caseId: string,
  state: InvestigationState,
  workflow: HandoffCase["workflow"],
  importMeta: HandoffCase["importMeta"],
  latest: () => Promise<HandoffCheckpoint | null>,
): Promise<CockpitHandoffSummary | null> {
  try {
    const checkpoint = await latest();
    if (!checkpoint) return null;
    const [markers, distinct, outcomes] = await Promise.all([
      new FalsePositiveStore(ctx.store).peek(caseId),
      loadDistinctBareHosts(ctx.options.hostDuplicateDismissalStore, caseId),
      ctx.options.findingOutcomeStore?.load(caseId) ?? Promise.resolve([]),
    ]);
    const current = {
      state: applyFalsePositive(state, markers),
      compare: comparableState(state, markers, outcomes),
      workflow,
      importMeta,
      ...(distinct ? { distinct } : {}),
    };
    const since = await sinceHandoffOf(checkpoint, current, inMemoryRowReader(state.forensicTimeline));
    return {
      id: checkpoint.id,
      publishedAt: checkpoint.publishedAt,
      publishedBy: checkpoint.publishedBy,
      count: since.total,
      items: since.items.slice(0, COCKPIT_SINCE_ITEMS),
    };
  } catch {
    return null;
  }
}
