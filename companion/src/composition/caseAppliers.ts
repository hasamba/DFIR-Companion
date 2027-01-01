/**
 * The per-case sweeps every import path runs after it lands evidence, plus the undo checkpoint that
 * makes an import reversible. Lifted out of createApp by #416.
 *
 * These four belong together because they are all READ-MODIFY-WRITE passes over one case's already-
 * persisted state, all of them idempotent, and all of them called from the same three seams
 * (/import, ingestStreamed, the Velociraptor collect). Grouping them is what lets those seams take
 * ONE dependency instead of four.
 *
 * WHY WHITELIST AND NSRL WRITE FALSE-POSITIVE MARKERS rather than deleting anything: a known-good
 * hash is still evidence. Marking reuses the existing false-positive machinery, so the decision is
 * reversible, visible in the "False Positives" panel, and attributed — which "the importer dropped
 * it" never would be. Both are opt-in: an empty whitelist / absent NSRL set makes them no-ops.
 */
import type { CaseStore } from "../storage/caseStore.js";
import type { AppOptions } from "./appOptions.js";
import {
  AUTO_WHITELIST_NOTE_PREFIX,
  FalsePositiveStore,
  markerId,
  NSRL_NOTE_PREFIX,
  type FalsePositiveMarker,
} from "../analysis/falsePositive.js";
import { whitelistMatches } from "../analysis/iocWhitelist.js";
import { nsrlMatchIocs } from "../analysis/nsrl.js";
import { nsrlEventMatches } from "./nsrlRows.js";
import type { NsrlDb } from "../analysis/nsrlDb.js";
import { scriptBlockSignal } from "../analysis/tradecraftRules.js";
import { deobfuscateRows } from "./deobfuscationRows.js";
import {
  deltaCheckpoint,
  pushCheckpoint,
  type ImportCheckpoint,
  type SuperRowsUndo,
} from "../analysis/importUndo.js";
import { isImportBaseline, type ImportBaseline } from "../analysis/importBaseline.js";
import { baselineCheckpoint } from "../analysis/importUndoRows.js";
import { DEFAULT_PLAYBOOK_CONTROL, type PlaybookControl } from "../analysis/playbookControl.js";
import type { PlaybookTask } from "../analysis/playbook.js";
import { applyFalsePositive } from "../analysis/falsePositive.js";
import { ScopeStore } from "../analysis/scope.js";
import { projectScope } from "../analysis/scopeProject.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import { loadHostAliasIndex } from "../analysis/hostScopeLoad.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { yieldToEventLoop } from "../analysis/yieldToEventLoop.js";
import { createPlaybookSyncQueue } from "./playbookSyncQueue.js";
import { isFrozenCase } from "../routes/importCaseGuard.js";
import { caseOpenState } from "../routes/caseOpenState.js";
import { derivePlaybookTasksYielding } from "../analysis/playbookYielding.js";

/** How a playbook derive reads the case: its own whole-case load, or the shared case-open copy. */
type PlaybookStateRead = "own" | "case-open";

export interface CaseAppliersDeps {
  store: CaseStore;
  options: AppOptions;
  /** Serializes a case's load->save critical section (see createApp's runStateExclusive). */
  runStateExclusive: <T>(caseId: string, fn: () => Promise<T>) => Promise<T>;
  /**
   * The LIVE NSRL SQLite handle. A function, not a value: Settings -> NSRL connect/disconnect swaps
   * it at runtime, and a captured value would keep answering from a closed database.
   */
  nsrlDb: () => NsrlDb | undefined;
}

export interface CaseAppliers {
  /** The shared FalsePositiveStore the whitelist/NSRL sweeps write through. */
  readonly falsePositives: FalsePositiveStore;
  /**
   * `beforeState` is the import section's baseline (#1874) or, from a caller that still snapshots,
   * the full pre-import state. `afterState` is the state the import left; a full-state caller that
   * holds it passes it, otherwise the current state is loaded. A baseline needs neither: its
   * checkpoint is built from the rows the import changed, and must be pushed while the section is
   * still held (the journal it reads goes with the section). `superRows`: super-timeline rows the
   * action rewrote in place (#2220, a Sigma re-grade) — Undo writes their old copies back.
   */
  pushImportCheckpoint(
    caseId: string,
    beforeState: InvestigationState | ImportBaseline,
    label: string,
    afterState?: InvestigationState,
    superRows?: SuperRowsUndo,
    /** The stored names whose cloud-ledger batches this step also covers (#2540: a drop batch). */
    ledgerLabels?: readonly string[],
  ): Promise<void>;
  applyWhitelistToCase(caseId: string): Promise<{ matched: number; added: number }>;
  applyDeobfuscationToCase(
    caseId: string,
    opts?: { reanalyzeStale?: boolean },
  ): Promise<{ deobfuscated: number; newIocs: number; reanalyzed: number }>;
  applyNsrlToCase(caseId: string): Promise<{ matchedIocs: number; matchedEvents: number; added: number }>;
  loadPlaybookControl(caseId: string): Promise<PlaybookControl>;
  syncPlaybook(caseId: string): Promise<PlaybookTask[]>;
  /** The saved playbook; derives once only when the case has never had one saved (#3494). */
  readPlaybook(caseId: string): Promise<PlaybookTask[]>;
  /** Rebuild the playbook after a real synthesis run and push the change (#3494). Never throws. */
  syncPlaybookAfterSynthesis(caseId: string): void;
  /** syncPlaybook's answer with nothing saved (#2515 — the AI preview). */
  previewPlaybook(caseId: string): Promise<PlaybookTask[]>;
}

export function createCaseAppliers({
  store,
  options,
  runStateExclusive,
  nsrlDb,
}: CaseAppliersDeps): CaseAppliers {
  // Client-confirmed false-positive findings/IOCs. Marking one re-runs synthesis so the AI
  // re-derives its conclusions without it.
  const falsePositives = new FalsePositiveStore(store);

  // #76: push what it takes to get back to the PRE-import investigation state (findings + IOCs +
  // timeline + MITRE + attacker path — everything the import and its synthesis change) onto the
  // per-case undo stack so the whole import can be rolled back. Since #1874 that is the inverse
  // delta from the post-import state (analysis/importUndoDelta.ts), not a full copy of the case.
  // Best-effort — undo is a convenience and must NEVER break the import. Callers gate on whether
  // the import actually changed anything (no checkpoint for a no-op re-import).
  async function pushImportCheckpoint(
    caseId: string,
    beforeState: InvestigationState | ImportBaseline,
    label: string,
    afterState?: InvestigationState,
    superRows?: SuperRowsUndo,
    ledgerLabels: readonly string[] = [],
  ): Promise<void> {
    const undoStore = options.importUndoStore;
    if (!undoStore) return;
    try {
      const at = new Date().toISOString();
      const built = await checkpointFor(caseId, beforeState, label, at, afterState);
      const withRows = superRows ? { ...built, superRows } : built;
      // The cloud-record ledger batches this import committed (#2301): Undo forgets them.
      const cloudBatches = (await options.cloudRecordStore?.claimBatches(caseId, label, ledgerLabels)) ?? [];
      const checkpoint = cloudBatches.length ? { ...withRows, cloudBatches } : withRows;
      // Atomic load->push->save under the store's per-case lock: overlapping imports (e.g. bulk
      // import firing requests seconds apart while the previous one's async work is still in
      // flight) must not race on the same undo-stack file (lost checkpoints, duplicate huge
      // simultaneous tmp writes).
      await undoStore.mutate(caseId, (stack) => ({
        stack: pushCheckpoint(stack, checkpoint, undoStore.depth(), undoStore.byteBudget()),
        result: undefined,
      }));
      options.onImportUndo?.(caseId);
    } catch (err) {
      // Non-fatal, but never silent: a checkpoint too large to serialize (RangeError past V8's max
      // string length) or a failed write means Undo will not cover this import.
      const reason = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
      getServerLogger().warn(
        `[import-undo] could not save the undo checkpoint before "${label}"; Undo will not cover this import (${reason})`,
        { caseId },
      );
    }
  }

  async function checkpointFor(
    caseId: string,
    beforeState: InvestigationState | ImportBaseline,
    label: string,
    at: string,
    afterState?: InvestigationState,
  ): Promise<ImportCheckpoint> {
    if (isImportBaseline(beforeState) && !beforeState.full) {
      const built =
        options.stateStore && (await baselineCheckpoint(options.stateStore, beforeState, label, at));
      if (!built) throw new Error("the import's journal is no longer available");
      return built;
    }
    const before = isImportBaseline(beforeState) ? beforeState.full! : beforeState;
    const after = afterState ?? (await options.stateStore?.load(caseId));
    // No state store (tests only — undo itself needs one): keep the full copy.
    return after ? deltaCheckpoint(label, at, before, after) : { label, at, state: before };
  }

  // A state push for the dashboards watching the case; the app loads the case only if one is (#1874).
  function announceState(caseId: string): void {
    if (options.onStateChanged) return options.onStateChanged(caseId);
    if (options.onState && options.stateStore)
      void options.stateStore.load(caseId).then(options.onState, () => undefined);
  }

  // ── IOC whitelist (Phase 2 of #35) ─────────────────────────────────────────────────────────
  // A GLOBAL, environment-level set of "known-good" patterns the analyst maintains (internal IP
  // ranges as CIDR, known-good hashes, regexes for internal domains). An IOC matching a rule is
  // auto-marked a FALSE POSITIVE — reusing the false-positive machinery, so it's reversible and
  // shows in the "False Positives" panel. Auto-applied on import; also on demand per case.
  //
  // Pure read-modify-write on false-positive.json (no re-synthesis here — the caller decides).
  // Returns how many IOCs matched and how many NEW markers were added.
  async function applyWhitelistToCase(caseId: string): Promise<{ matched: number; added: number }> {
    if (!options.iocWhitelistStore || !options.stateStore) return { matched: 0, added: 0 };
    // A damaged file reads as no rules and is logged once (#3857), instead of failing every import.
    const rules = await options.iocWhitelistStore.loadForMatching();
    if (rules.length === 0) return { matched: 0, added: 0 };
    // Reads IOCs only, so the overview load, which skips the forensic timeline (#1874).
    const state = await options.stateStore.loadOverview(caseId);
    const matches = whitelistMatches(state.iocs, rules);
    if (matches.length === 0) return { matched: 0, added: 0 };
    // #1902: under the false-positive file lock, so a parallel analyst mark is never overwritten.
    const { result: added } = await falsePositives.update(caseId, (markers) => {
      const byId = new Map<string, FalsePositiveMarker>(markers.map((m) => [m.id, m]));
      let fresh = 0;
      for (const { ioc, rule } of matches) {
        const id = markerId("ioc", ioc.value);
        if (byId.has(id)) continue;
        byId.set(id, {
          id,
          kind: "ioc",
          ref: ioc.value,
          reason: "known-good-tool",
          note: `${AUTO_WHITELIST_NOTE_PREFIX}${rule.match} ${rule.pattern}${rule.note ? ` — ${rule.note}` : ""}`,
          markedAt: new Date().toISOString(),
          markedBy: "anonymous",
          source: "auto-whitelist",
          label: ioc.value,
        });
        fresh++;
      }
      return { next: fresh > 0 ? [...byId.values()] : null, result: fresh };
    });
    return { matched: matches.length, added };
  }

  // Apply the deobfuscation pass to a case: scan the forensic timeline for obfuscated command
  // lines (PowerShell -enc, base64 blobs), decode them, extract hidden IOCs, and persist.
  // Pure read-modify-write on state.json (no re-synthesis here — the caller decides).
  // Returns how many events were decoded and how many new IOCs were extracted.
  async function applyDeobfuscationToCase(
    caseId: string,
    // Re-decode events whose stored result came from an older decoder (#909 item 2). Off by
    // default: the sweep stays idempotent for automatic runs, and re-analysis — which rewrites
    // stored findings — is something the analyst asks for.
    opts: { reanalyzeStale?: boolean } = {},
  ): Promise<{ deobfuscated: number; newIocs: number; reanalyzed: number }> {
    if (!options.stateStore) return { deobfuscated: 0, newIocs: 0, reanalyzed: 0 };
    // #1874: streamed, and only the decoded rows and the IOC list are written (deobfuscationRows.ts).
    const outcome = await runStateExclusive(caseId, () =>
      deobfuscateRows(options.stateStore!, caseId, {
        reanalyzeStale: opts.reanalyzeStale,
        gradeDerived: scriptBlockSignal,
      }),
    );
    if (outcome.changed) announceState(caseId);
    return { deobfuscated: outcome.deobfuscated, newIocs: outcome.newIocs, reanalyzed: outcome.reanalyzed };
  }

  // ── NSRL known-good hashes (#63) ───────────────────────────────────────────────────────────────
  // A GLOBAL set of known-software file hashes (NIST NSRL / RDS). A forensic event whose file hash —
  // or an IOC whose value — is in the set is a known-good file, auto-marked a FALSE POSITIVE to
  // reduce noise. Reuses the false-positive machinery (reversible, shown in "False Positives").
  // Auto-applied on import; also on demand per case. Opt-in (the set starts empty).
  //
  // Marks an ioc BY VALUE and an event BY ID, so the raw evidence is preserved and un-marking
  // restores it. Returns how many IOCs/events matched and how many NEW markers were added.
  async function applyNsrlToCase(
    caseId: string,
  ): Promise<{ matchedIocs: number; matchedEvents: number; added: number }> {
    if (!options.stateStore) return { matchedIocs: 0, matchedEvents: 0, added: 0 };
    // A hash is known-good if EITHER backend has it: the flat in-memory set (small custom lists) or
    // the on-demand SQLite RDS (the full ~160 GB set).
    const flat = options.nsrlStore ? await options.nsrlStore.load() : undefined;
    const haveFlat = Boolean(flat && flat.size > 0);
    const db = nsrlDb();
    if (!haveFlat && !db) return { matchedIocs: 0, matchedEvents: 0, added: 0 };
    const lookup = (h: string): boolean => (flat?.has(h) ?? false) || (db?.has(h) ?? false);
    // #1874: the IOCs from the overview, the events a page at a time — never the whole case at once.
    const iocMatches = nsrlMatchIocs((await options.stateStore.loadOverview(caseId)).iocs, lookup);
    const eventMatches = await nsrlEventMatches(options.stateStore, caseId, lookup);
    if (iocMatches.length === 0 && eventMatches.length === 0)
      return { matchedIocs: 0, matchedEvents: 0, added: 0 };
    // #1902: under the false-positive file lock, so a parallel analyst mark is never overwritten.
    const { result: added } = await falsePositives.update(caseId, (markers) => {
      const byId = new Map<string, FalsePositiveMarker>(markers.map((m) => [m.id, m]));
      const now = new Date().toISOString();
      let fresh = 0;
      for (const { ioc, hash } of iocMatches) {
        const id = markerId("ioc", ioc.value);
        if (byId.has(id)) continue;
        byId.set(id, {
          id,
          kind: "ioc",
          ref: ioc.value,
          reason: "known-good-tool",
          note: `${NSRL_NOTE_PREFIX}hash (${hash})`,
          markedAt: now,
          markedBy: "anonymous",
          source: "nsrl",
          label: ioc.value,
        });
        fresh++;
      }
      for (const { event, hash } of eventMatches) {
        const id = markerId("event", event.id);
        if (byId.has(id)) continue;
        byId.set(id, {
          id,
          kind: "event",
          ref: event.id,
          reason: "known-good-tool",
          note: `${NSRL_NOTE_PREFIX}file (${hash})`,
          markedAt: now,
          markedBy: "anonymous",
          source: "nsrl",
          label: event.description,
        });
        fresh++;
      }
      return { next: fresh > 0 ? [...byId.values()] : null, result: fresh };
    });
    return { matchedIocs: iocMatches.length, matchedEvents: eventMatches.length, added };
  }

  // Per-case playbook derivation (issue #36). The playbook + hunt-suggestion/outcome ROUTES live in
  // routes/playbookHunts.ts; these two helpers are shared with the POST /cases/:id/push/iris route,
  // which is why they are here rather than inside that route module.
  async function loadPlaybookControl(caseId: string): Promise<PlaybookControl> {
    return options.playbookControlStore
      ? options.playbookControlStore.load(caseId)
      : { ...DEFAULT_PLAYBOOK_CONTROL };
  }

  // Re-derive against current state honoring the case's template setting (no-op-safe write).
  // Serialized per case (#3494): see playbookSyncQueue.ts.
  const syncPlaybook = createPlaybookSyncQueue((caseId: string, read?: PlaybookStateRead) =>
    derivePlaybook(caseId, true, read),
  );
  // #3494: the read paths (the panel, the coach card) read the saved playbook and never rebuild it.
  // A case that has never had one saved derives once, so an older case does not show empty.
  async function readPlaybook(caseId: string): Promise<PlaybookTask[]> {
    if (!options.playbookStore) return [];
    const stored = await options.playbookStore.loadStored(caseId);
    if (stored) return stored;
    return options.stateStore ? firstRead(caseId) : [];
  }
  // Queued so concurrent first reads (the panel and the coach card at case open) cost one derive:
  // a read that waited behind another finds the playbook that one saved.
  // #3664: that first derive is a panel read, so it reads the case through the shared case-open copy
  // the other panel GETs share, instead of a second whole-case load of its own.
  const firstRead = createPlaybookSyncQueue(
    async (caseId: string) =>
      (await options.playbookStore?.loadStored(caseId)) ?? syncPlaybook(caseId, "case-open"),
  );
  // #3494: after a real synthesis run (any path) the playbook follows the new findings and next
  // steps. Fire-and-forget and never fatal; the "Sync from analysis" button is the recovery.
  function syncPlaybookAfterSynthesis(caseId: string): void {
    if (!options.playbookStore || !options.stateStore) return;
    void yieldToEventLoop() // #2058: the derive rebuilds the asset graph
      .then(() => syncPlaybook(caseId))
      .then(() => options.onPlaybook?.(caseId))
      .catch((err: unknown) => {
        const reason = err instanceof Error ? err.message : String(err);
        getServerLogger().warn(`[playbook] rebuild after synthesis failed: ${reason}`, { caseId });
      });
  }
  // The same derivation, saving nothing (#2515): the AI preview's playbook-hunt tasks.
  const previewPlaybook = (caseId: string): Promise<PlaybookTask[]> => derivePlaybook(caseId, false);

  async function derivePlaybook(
    caseId: string,
    persist: boolean,
    read: PlaybookStateRead = "own",
  ): Promise<PlaybookTask[]> {
    if (!options.playbookStore || !options.stateStore)
      return options.playbookStore ? options.playbookStore.load(caseId) : [];
    // #2437: a closed or archived case is the handed-over record, and opening it must not change it.
    // Its stored tasks are returned as they are (load sorts them as sync does), nothing is re-derived.
    if (await isFrozenCase(store, caseId)) return options.playbookStore.load(caseId);
    // "case-open": the read-only shared copy (routes/caseOpenState.ts), never modified by the derive.
    const stored =
      read === "case-open"
        ? await caseOpenState(store, options.stateStore).load(caseId)
        : await options.stateStore.load(caseId);
    // A cleared or out-of-scope finding gets no task, as it gets no place in the report.
    const scope = await new ScopeStore(store).load(caseId);
    const state = applyFalsePositive(projectScope(stored, scope), await falsePositives.load(caseId));
    const { useTemplates } = await loadPlaybookControl(caseId);
    const aliasIndex = await loadHostAliasIndex(
      { assetOverrides: options.assetOverridesStore, fleet: options.velociraptorClientStore },
      caseId,
    );
    // #1418: the AI-written per-finding tasks; a finding without one gets the deterministic fallback.
    const findingTasks = options.findingTaskStore ? await options.findingTaskStore.load(caseId) : {};
    const opts = { useTemplates, aliasIndex, findingTasks };
    // #3664: the derive runs in slices, so a large case does not hold the server for seconds. It runs
    // before the frozen re-check below, so a case closed while it ran is still never written.
    const seeds = await derivePlaybookTasksYielding(state, opts);
    // #3494: a rebuild after synthesis runs detached, so the case may have closed during the loads.
    if (persist && (await isFrozenCase(store, caseId))) return options.playbookStore.load(caseId);
    return persist
      ? options.playbookStore.sync(caseId, state, opts, () => seeds)
      : options.playbookStore.previewSync(caseId, state, opts, () => seeds);
  }

  return {
    falsePositives,
    pushImportCheckpoint,
    applyWhitelistToCase,
    applyDeobfuscationToCase,
    applyNsrlToCase,
    loadPlaybookControl,
    syncPlaybook,
    readPlaybook,
    syncPlaybookAfterSynthesis,
    previewPlaybook,
  };
}
