import type { AppOptions } from "./appOptions.js";
import type { ForensicEvent, InvestigationState, Severity } from "../analysis/stateTypes.js";
import { demoteBelowSeverity, resolveForensicMinSeverity, SEVERITY_RANK } from "../analysis/forensicGate.js";
import { isGradePending, withoutGradePending, type DemoteOptions } from "../analysis/gradeMark.js";
import { syncAttackerRows, type AttackerSyncResult } from "../analysis/attackerAddressSync.js";
import { readAttackerAddresses } from "../analysis/attackerRaiseMerge.js";
import { maliciousAddresses } from "../analysis/entraAppCredentialSignIn.js";
import { IocAttributionStore } from "../analysis/iocAttributionStore.js";
import { syncTrustedActivity } from "../analysis/trustedActivitySync.js";
import { trustedSyncDeps } from "../routes/trustedActivityDeps.js";
import type { CaseStore } from "../storage/caseStore.js";
import { getServerLogger } from "../logging/serverLogger.js";

/**
 * The forensic gate's demote: route sub-threshold (Info by default) telemetry to the super-timeline
 * only. The super-timeline already captured these rows (the dual-write at each import seam); this
 * drops them from the forensic timeline so the model only synthesizes graded signal. Promotion
 * re-adds them if the analyst wants (pipeline.promoteSuperTimeline, NOT this gate). Threshold:
 * per-case forensic-gate ?? DFIR_FORENSIC_MIN_SEVERITY ?? "Low". Lifted out of importIngest.ts.
 *
 * The demote is CASE-WIDE, so with concurrent imports it can fire between another import's snapshot
 * and that import's dual-write, stripping rows the owning import had not yet copied to super — they
 * would then exist in neither timeline. The capture below closes that: a row may only leave the
 * forensic timeline after it is written to the super-timeline in this same critical section, and a
 * failed capture keeps every row. append() dedups by id, so re-capturing a row the seam already
 * wrote is free. With no super-timeline store wired there is nowhere to capture to, and the gate
 * removes the rows anyway — the behaviour this path has always had.
 *
 * #1874: it no longer loads and saves the whole case. The severity index finds the candidates (a
 * missing or unrecognized severity is a candidate, as it always was), demoteBelowSeverity applies
 * the exact rule to them (a promoted row or a manual event stays, #1919), and the demoted rows are
 * deleted by row id.
 *
 * #2891: a row still carrying the grade mark (analysis/gradeMark.ts) has not had the content tagger's
 * promotion window yet — a crash between its import's stamp and tag, or a tagger that failed. It never
 * leaves here, whatever its severity, unless the caller vouches that the tagger just finished on it
 * (`opts.graded`, the settle's own rows). Start-up recovery grades the rest. The capture copies are
 * written to the super-timeline without the mark: the raw record never carries it.
 *
 * #4029: the attacker-address sync runs first, in the same lock section. Every import, re-grade and
 * recovery path ends in this demote, after the content tagger and the caps, so this one place is what
 * makes a labelled address raise a row on all of them — before the gate would move the row out.
 */
export interface ImportDemoteDeps {
  options: AppOptions;
  runStateExclusive: RunExclusive;
  /** The case files, for the analyst's IOC labels. Without them no row is raised or lowered. */
  store?: Pick<CaseStore, "stateDir">;
}

type RunExclusive = <T>(caseId: string, fn: () => Promise<T>) => Promise<T>;

export interface ImportDemote {
  /** Remove every sub-threshold forensic row; returns the rows removed, in timeline order. */
  demoteForensic(caseId: string, opts?: DemoteOptions): Promise<ForensicEvent[]>;
  /** The same demote, returning the case state afterwards (one load — for callers that diff it). */
  demoteForensicForCase(caseId: string, opts?: DemoteOptions): Promise<InvestigationState>;
  /**
   * Bring the rows in line with the analyst's `attacker` labels (#4029) and demote only the rows that
   * lowers. Null when the labels could not be read: nothing was changed. `run` is the lock to hold.
   */
  syncAttackerRows(caseId: string, run?: RunExclusive): Promise<AttackerSyncResult | null>;
}

export function createImportDemote({ options, runStateExclusive, store }: ImportDemoteDeps): ImportDemote {
  const labels = store ? new IocAttributionStore(store) : undefined;
  const warn = (message: string): void => getServerLogger().warn(message);

  /** The case minimum: the lowest grade that stays in the forensic timeline. */
  async function minimumOf(caseId: string): Promise<Severity> {
    const gate = await options.forensicGateControlStore?.load(caseId);
    return resolveForensicMinSeverity(gate?.minSeverity, process.env.DFIR_FORENSIC_MIN_SEVERITY);
  }

  /** Copy rows to the super-timeline before they leave; false keeps them (the capture failed). */
  async function capture(caseId: string, rows: ForensicEvent[], refresh = false): Promise<boolean> {
    if (!options.superTimelineStore) return true;
    try {
      await options.superTimelineStore.append(caseId, rows);
      // Append leaves a copy it already holds alone. A row the label kept here may have been edited since
      // (an agent update, a fold), and it is about to be deleted: its copy takes the current text (#4029).
      if (refresh) await options.superTimelineStore.rehome(caseId, rows);
      options.onSuperTimeline?.(caseId);
      return true;
    } catch (err) {
      // Capture failed — keep the rows in the forensic timeline rather than dropping them on
      // the floor; the next import/demote will retry. #3183: say so (count only, never content).
      logCaptureFailed(caseId, rows.length, err);
      return false;
    }
  }

  /** The label sync, inside the caller's lock section. Null when the labels could not be read. */
  async function syncInLock(
    caseId: string,
    min: Severity,
    graded?: ReadonlySet<string>,
  ): Promise<AttackerSyncResult | null> {
    const stateStore = options.stateStore;
    const addresses = await readAttackerAddresses(labels, caseId, warn);
    if (!stateStore || !addresses) return null;
    return syncAttackerRows(
      {
        store: stateStore,
        addresses,
        graded,
        // With no gate configured nothing is ever demoted, so nothing leaves here either.
        leaves: (e) => !!options.forensicGateControlStore && demoteBelowSeverity([e], min).demoted.length > 0,
        capture: (rows) => capture(caseId, rows, true),
        malicious: async () =>
          maliciousAddresses((await stateStore.loadOverview(caseId)).iocs, new Date().toISOString()),
      },
      caseId,
    );
  }

  /** A raised row is no longer routine activity of a trusted source, and a lowered one may be again. */
  async function retagTrusted(caseId: string): Promise<void> {
    const deps = store && trustedSyncDeps(options, store, (m) => getServerLogger().info(m));
    if (deps) await syncTrustedActivity(deps, caseId);
  }

  async function syncRows(caseId: string, run: RunExclusive = runStateExclusive) {
    const result = await run(caseId, async () => syncInLock(caseId, await minimumOf(caseId)));
    if (result?.changed) await retagTrusted(caseId);
    return result;
  }

  async function demoteForensic(caseId: string, opts: DemoteOptions = {}): Promise<ForensicEvent[]> {
    const stateStore = options.stateStore;
    const gate = options.forensicGateControlStore;
    if (!stateStore || !gate) return [];
    let relabelled = false;
    const removed = await runStateExclusive(caseId, async () => {
      const min = await minimumOf(caseId);
      const synced = await syncQuietly(caseId, min, opts.graded);
      relabelled = !!synced?.changed;
      const left = synced?.demoted ?? [];
      const keep = Object.keys(SEVERITY_RANK).filter(
        (s) => SEVERITY_RANK[s as keyof typeof SEVERITY_RANK] >= SEVERITY_RANK[min],
      );
      const candidates = await stateStore.forensicRowsOutsideSeverities(caseId, keep);
      const byId = new Map(candidates.map((r) => [r.event, r.rowId]));
      const { demoted: below } = demoteBelowSeverity(
        candidates.map((r) => r.event),
        min,
      );
      const demoted = below.filter((e) => !isGradePending(e) || !!opts.graded?.has(e.id));
      logHeld(caseId, below.length - demoted.length);
      if (!demoted.length || !(await capture(caseId, demoted.map(withoutGradePending)))) return left;
      await stateStore.deleteForensicRows(
        caseId,
        demoted.map((e) => byId.get(e)!),
      );
      return [...left, ...demoted];
    });
    if (relabelled) await retagTrusted(caseId);
    return removed;
  }

  // An import never fails because of a label: the rows then keep their own grades until the next sync.
  async function syncQuietly(caseId: string, min: Severity, graded?: ReadonlySet<string>) {
    try {
      return await syncInLock(caseId, min, graded);
    } catch (err) {
      warn(`[attacker-address] ${caseId}: labelled addresses were not applied: ${(err as Error).message}`);
      return null;
    }
  }

  async function demoteForensicForCase(caseId: string, opts?: DemoteOptions): Promise<InvestigationState> {
    const removed = await demoteForensic(caseId, opts);
    const state = await options.stateStore!.load(caseId);
    if (removed.length) options.onState?.(state);
    return state;
  }

  return { demoteForensic, demoteForensicForCase, syncAttackerRows: syncRows };
}

// Rows held back because the tagger has not finished on them (#2891) — a WARN, so an analyst reading the
// log can tell why Info rows are still in the forensic timeline. Start-up recovery grades them.
function logHeld(caseId: string, held: number): void {
  if (!held) return;
  getServerLogger().warn(
    `[import] ${caseId}: ${held} row(s) below the forensic gate kept — the content tagger has not finished on them yet`,
    { caseId },
  );
}

// #3183: a failed capture keeps the rows in the AI-visible forensic timeline. One WARN per demote, so an
// outage of the super-timeline store is visible in the log rather than silently growing the timeline.
function logCaptureFailed(caseId: string, rows: number, err: unknown): void {
  getServerLogger().warn(
    `[import] ${caseId}: super-timeline capture of ${rows} row(s) failed — kept in the forensic timeline, will retry on the next demote: ${err instanceof Error ? err.message : String(err)}`,
    { caseId },
  );
}
