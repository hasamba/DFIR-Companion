import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { caseOpenState } from "./caseOpenState.js";
import { deriveCockpit, type CockpitAction, type CockpitSnapshot } from "../analysis/cockpit.js";
import type { CockpitStory } from "../analysis/cockpitStory.js";
import { deriveCockpitStoryYielding } from "../analysis/cockpitStoryYielding.js";
import { trackedWork } from "../analysis/pendingWork.js";
import { CockpitStore } from "../analysis/cockpitStore.js";
import { importStepsOf, type ImportSteps } from "../analysis/cockpitImportSteps.js";
import type { HostAliasIndex } from "../analysis/hostAlias.js";
import {
  loadHostAliasIndex,
  loadPendingHostDuplicates,
  stateWithoutFalsePositives,
} from "../analysis/hostScopeLoad.js";
import { FalsePositiveStore } from "../analysis/falsePositive.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import { logActivity } from "../analysis/activityLog.js";
import { PinLimitError } from "../analysis/pinnedFindings.js";
import type { RouteContext } from "./context.js";
import { HandoffCheckpointStore } from "../analysis/handoffCheckpointStore.js";
import { cockpitSinceHandoff } from "./handoffLoad.js";
import type { ContainmentCounts } from "../analysis/containment.js";
import { loadContainmentSummary } from "../analysis/containmentLoad.js";
import { containmentSources } from "./containment.js";
import { hostScopeViewLoader } from "./hostScope.js";
import { NO_SCOPE, ScopeStore, type ScopeWindow } from "../analysis/scope.js";
import { projectScope } from "../analysis/scopeProject.js";

const CARD_ACTIONS = new Set<CockpitAction>(["pin", "unpin", "dismiss", "restore", "defer", "assign"]);

/**
 * The story a card action's snapshot carries instead of a derived one. A card action reads only the
 * cards (allCards) and answers its decision, so it never derives the story: two actions on one card
 * then have only short awaits and apply in the order they arrive. Its sections never read the story.
 */
const CARD_ACTION_STORY: CockpitStory = {
  stages: [],
  missingStages: [],
  shape: {
    firstAt: null,
    lastAt: null,
    dwellMs: null,
    hosts: [],
    hostsTotal: 0,
    accounts: [],
    accountsTotal: 0,
  },
  conclusion: "",
  attackerPath: "",
  synthesizedAt: null,
  staleEventCount: 0,
  conclusionsOutOfDate: false,
};

function allCards(snapshot: CockpitSnapshot) {
  return [
    ...snapshot.sections.leads,
    ...snapshot.sections.hypotheses,
    ...snapshot.sections.steps,
    ...snapshot.sections.contradictions,
    ...snapshot.sections.gaps,
    ...snapshot.sections.changes,
    ...snapshot.sections.activity,
    ...snapshot.sections.blockers,
    ...snapshot.parked,
  ];
}

/**
 * The default Now cockpit (issue #375). The route composes state owned by existing subsystems and
 * adds only cockpit-specific decisions/review timestamps in state/cockpit.json.
 */
export function registerCockpitRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;
  const cockpitStore = new CockpitStore(store);
  const handoffCheckpoints = new HandoffCheckpointStore(store); // #3239 shared baseline
  const falsePositives = new FalsePositiveStore(store); // #3342; peek only — a read never migrates
  const containmentSrc = containmentSources(ctx);
  const hostScopeView = hostScopeViewLoader(ctx);
  const scopeStore = new ScopeStore(store);

  async function resolveInvestigator(caseId: string, requested: unknown): Promise<string> {
    const explicit = typeof requested === "string" ? requested.trim() : "";
    if (explicit) return explicit.slice(0, 120);
    const meta = await store.getCaseMeta(caseId);
    return meta?.investigator?.trim().slice(0, 120) || "analyst";
  }

  /**
   * Pairs still awaiting a merge decision, or none when the review feature is not wired.
   *
   * TAKES THE ALREADY-LOADED STATE. StateStore.load() is uncached — a full SQLite round-trip plus a
   * map over every forensic event — and this endpoint is polled, so letting the shared helper load
   * its own copy meant parsing the whole case twice per cockpit refresh. Handing it the state the
   * snapshot already holds is why the call below waits on that one load instead of running beside it.
   *
   * Fully guarded and fail-quiet: this is one card in a snapshot of a dozen, and the cockpit is the
   * dashboard's default view. A store that throws here must not take the whole cockpit down with it
   * — the header chip and the Duplicate Hosts panel both load the same list independently, so a
   * missed card costs a redundant surface, not the decision.
   */
  async function pendingHostDuplicates(caseId: string, state: InvestigationState) {
    const { assetOverridesStore, hostDuplicateDismissalStore } = options;
    if (!assetOverridesStore || !hostDuplicateDismissalStore) return [];
    try {
      return await loadPendingHostDuplicates(
        {
          state: { load: async () => state },
          assetOverrides: assetOverridesStore,
          dismissals: hostDuplicateDismissalStore,
          ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
          ...(options.superTimelineStore ? { superTimeline: options.superTimelineStore } : {}),
        },
        caseId,
      );
    } catch {
      return [];
    }
  }

  /**
   * The host alias index (analyst "Same host" merges + fleet links) the story folds host spellings
   * with (#2066). Fail-quiet for the same reason as pendingHostDuplicates: on error the story shows
   * hosts unmerged, as it did before, instead of taking the whole cockpit down.
   */
  async function hostAliasIndex(caseId: string): Promise<HostAliasIndex | undefined> {
    if (!options.assetOverridesStore && !options.velociraptorClientStore) return undefined;
    try {
      return await loadHostAliasIndex(
        {
          ...(options.assetOverridesStore ? { assetOverrides: options.assetOverridesStore } : {}),
          ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
        },
        caseId,
      );
    } catch {
      return undefined;
    }
  }

  // Derived undo/redo steps per case, keyed by the stack file's mtime + size. The cockpit is polled
  // and the stack can hold hundreds of MB of deltas, so it is parsed only when the file changed.
  const importStepsCache = new Map<string, { key: string; steps: ImportSteps }>();

  /**
   * The latest Undo / Redo of an import (#2466). Fail-quiet like the two loaders above: an
   * unreadable stack costs one change card, never the whole cockpit.
   */
  async function importSteps(caseId: string): Promise<ImportSteps | undefined> {
    const undoStore = options.importUndoStore;
    if (!undoStore) return undefined;
    try {
      const file = await undoStore.stat(caseId);
      const key = file ? `${file.mtimeMs}:${file.size}` : "absent";
      const cached = importStepsCache.get(caseId);
      if (cached?.key === key) return cached.steps;
      const steps = file ? importStepsOf(await undoStore.load(caseId)) : {};
      importStepsCache.set(caseId, { key, steps });
      return steps;
    } catch {
      return undefined;
    }
  }

  async function loadSnapshot(
    caseId: string,
    requestedInvestigator?: unknown,
    signal?: AbortSignal,
    withStory = true,
  ): Promise<CockpitSnapshot | null> {
    if (!(await store.caseExists(caseId))) return null;
    const stateStore = options.stateStore;
    if (!stateStore) throw new Error("state store not configured");
    const investigator = await resolveInvestigator(caseId, requestedInvestigator);
    // Every caller reads the shared case-open state (#2126), read-only. Only the GET passes a signal;
    // the card action (#3547) reads it with none, so it still runs to the end if its client leaves.
    const state = await caseOpenState(store, stateStore).load(caseId, signal ? { signal } : undefined);
    if (signal?.aborted) return null; // #2121: the caller has gone, derive nothing for it
    const [
      hypotheses,
      workflows,
      pins,
      importMeta,
      synthMeta,
      decisions,
      hostDuplicates,
      aliasIndex,
      steps,
      markers,
      outOfScopeSpellings,
      timeScope,
    ] = await Promise.all([
      options.hypothesisStore?.load(caseId) ?? Promise.resolve([]),
      options.findingWorkflowStore?.load(caseId) ?? Promise.resolve([]),
      options.pinnedFindingsStore?.load(caseId) ?? Promise.resolve([]),
      options.importMetaStore?.load(caseId),
      options.synthMetaStore?.load(caseId),
      cockpitStore.load(caseId),
      pendingHostDuplicates(caseId, state),
      hostAliasIndex(caseId),
      importSteps(caseId),
      falsePositives.peek(caseId),
      // Only the GET (the one caller with a signal) shows the story; a card action never reads it.
      signal ? outOfScopeFor(caseId, signal) : Promise.resolve(undefined),
      timeScopeFor(caseId),
    ]);
    const sinceHandoff = await cockpitSinceHandoff(ctx, caseId, state, workflows, importMeta ?? null, () =>
      handoffCheckpoints.latest(caseId),
    );
    const containment = await containmentCounts(caseId, state, aliasIndex);
    // #3342: every card judges the case without its false-positive events, findings and IOCs, as
    // the report does. Duplicate hosts, containment and the handoff digest keep the raw state.
    // The time window (scope) narrows the story and the cards like every other derived panel;
    // "is there evidence at all" stays case-wide, so an empty window never asks for an import.
    const scoped = stateWithoutFalsePositives(projectScope(state, timeScope), markers);
    // #3668: the story in slices, so a large case's open does not hold the server for seconds.
    // Tracked: a client that leaves mid-derive keeps its heavy-read slot until the derive ends.
    const story = withStory
      ? await trackedWork(() =>
          deriveCockpitStoryYielding(
            scoped,
            synthMeta,
            aliasIndex,
            outOfScopeSpellings ? new Set(outOfScopeSpellings) : undefined,
          ),
        )
      : CARD_ACTION_STORY;
    if (signal?.aborted) return null; // #2121: the caller has gone
    const snapshot = deriveCockpit({
      state: scoped,
      story,
      evidencePresent: state.forensicTimeline.length > 0 || state.timeline.length > 0,
      sinceHandoff,
      ...(options.hypothesisStore ? { hypotheses } : {}),
      ...(options.findingWorkflowStore ? { workflows } : {}),
      ...(options.pinnedFindingsStore ? { pinnedFindingIds: pins.map((pin) => pin.findingId) } : {}),
      jobs: options.jobManager?.list(caseId) ?? [],
      importMeta,
      ...(steps ? { importSteps: steps } : {}),
      synthMeta,
      decisions,
      hostDuplicates,
      ...(aliasIndex ? { hostAliasIndex: aliasIndex } : {}),
      ...(outOfScopeSpellings ? { outOfScopeSpellings } : {}),
      investigator,
    });
    return containment ? { ...snapshot, containment } : snapshot;
  }

  /**
   * The case's time window, as the timeline and the report apply it. Fail-quiet like the loaders
   * here: an unreadable window costs the narrowing (the scope chip says it could not be read), never
   * the cockpit.
   */
  async function timeScopeFor(caseId: string): Promise<ScopeWindow> {
    try {
      return await scopeStore.load(caseId);
    } catch {
      return NO_SCOPE;
    }
  }

  /**
   * #3469: the hosts the story leaves out — the Scope panel's own view, so both agree. Fail-quiet
   * like the loaders here: without it the story keeps every host, as it did before.
   */
  async function outOfScopeFor(caseId: string, signal?: AbortSignal): Promise<string[] | undefined> {
    if (!options.hostScopeStore || !options.superTimelineStore || !options.stateStore) return undefined;
    try {
      return (await hostScopeView(caseId, signal)).outOfScopeSpellings;
    } catch {
      return undefined;
    }
  }

  /**
   * #3230: the containment counts strip. Fail-quiet like the loaders above — an unreadable
   * containment record costs the strip, never the cockpit (the Scope & Clearance panel says why).
   */
  async function containmentCounts(
    caseId: string,
    state: InvestigationState,
    aliasIndex: HostAliasIndex | undefined,
  ): Promise<ContainmentCounts | undefined> {
    try {
      const { counts } = await loadContainmentSummary(containmentSrc, caseId, {
        state,
        ...(aliasIndex ? { aliasIndex } : {}),
      });
      const any = counts.tracked.hosts + counts.tracked.accounts;
      const untracked = (counts.untracked?.hosts ?? 0) + (counts.untracked?.accounts ?? 0);
      return any || untracked ? counts : undefined;
    } catch {
      return undefined;
    }
  }

  app.get("/cases/:id/cockpit", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    // Before any read: nothing that happened up to here can be missing from the answer.
    const readStartedAt = new Date().toISOString();
    try {
      const snapshot = await loadSnapshot(req.params.id, req.query.investigator, requestAbortSignal(res));
      if (clientGone(res)) return;
      if (!snapshot) return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      return res.status(200).json({ ...snapshot, readStartedAt });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get("/cases/:id/cockpit/history", async (req: Request, res: Response) => {
    try {
      if (!(await store.caseExists(req.params.id))) {
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      }
      const rawLimit = Number(req.query.limit);
      const limit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(1000, Math.floor(rawLimit)) : 200;
      const state = await cockpitStore.load(req.params.id);
      return res.status(200).json({ history: state.history.slice(-limit) });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.patch("/cases/:id/cockpit/cards/:cardId", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    const action = String(req.body?.action ?? "") as CockpitAction;
    if (!CARD_ACTIONS.has(action)) return res.status(400).json({ error: "invalid cockpit action" });
    const requestedActor = req.body?.actor;
    const value = typeof req.body?.value === "string" ? req.body.value.trim().slice(0, 500) : "";
    if (action === "assign" && !value) return res.status(400).json({ error: "assignee is required" });
    if (action === "defer" && !Number.isFinite(Date.parse(value))) {
      return res.status(400).json({ error: "a valid defer timestamp is required" });
    }
    const caseId = req.params.id;
    try {
      const snapshot = await loadSnapshot(caseId, requestedActor, undefined, false); // no story

      if (!snapshot) return res.status(404).json({ error: `case ${caseId} does not exist` });
      const actor = snapshot.investigator;
      const card = allCards(snapshot).find((item) => item.id === req.params.cardId);
      if (!card) return res.status(404).json({ error: "cockpit card not found" });

      const findingId = card.target.findingId;
      const hypothesisId = card.target.hypothesisId;
      if (findingId && action === "pin" && options.pinnedFindingsStore) {
        await options.pinnedFindingsStore.pin(caseId, { findingId, pinnedBy: actor });
        options.onPins?.(caseId);
      } else if (findingId && action === "unpin" && options.pinnedFindingsStore) {
        await options.pinnedFindingsStore.unpin(caseId, findingId);
        options.onPins?.(caseId);
      } else if (findingId && action === "assign" && options.findingWorkflowStore) {
        await options.findingWorkflowStore.patch(caseId, findingId, { assignee: value, updatedBy: actor });
        options.onFindingWorkflow?.(caseId);
      } else if (hypothesisId && action === "assign" && options.hypothesisStore) {
        await options.hypothesisStore.update(caseId, hypothesisId, { assignee: value });
        options.onHypotheses?.(caseId);
      }

      const decisionState = await cockpitStore.recordAction(caseId, card.id, { action, actor, value });
      await logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: action === "assign" ? "collaboration" : "triage",
        action: `cockpit-${action}`,
        actor,
        detail: value ? `${card.title} — ${value}` : card.title,
        targetType: "cockpit-card",
        targetId: card.id,
      });
      const decision = decisionState.cards.find((item) => item.cardId === card.id) ?? null;
      return res.status(200).json({ decision });
    } catch (err) {
      if (err instanceof PinLimitError) {
        return res.status(409).json({ error: `pin limit reached (max ${err.max})`, max: err.max });
      }
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/cockpit/review", async (req: Request, res: Response) => {
    try {
      if (!(await store.caseExists(req.params.id))) {
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      }
      const investigator = await resolveInvestigator(req.params.id, req.body?.investigator);
      const review = await cockpitStore.markReviewed(req.params.id, investigator);
      await logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "collaboration",
        action: "cockpit-reviewed",
        actor: investigator,
        detail: "Marked the Now cockpit changes as reviewed",
        targetType: "cockpit",
      });
      return res.status(200).json({ review });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
