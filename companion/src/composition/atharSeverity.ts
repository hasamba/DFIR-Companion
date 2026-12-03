// The Athar severity step (#3169): after enrichment stores a NEW suspicious Athar verdict on an IP,
// raise the forensic-timeline events linked to it to High and promote its linked Info rows from the
// super-timeline at Medium (at most 50 per IP, newest first). The rules are in
// analysis/atharRaise.ts; this module does the reads and writes.
//
// THE FORENSIC / SUPER-TIMELINE BOUNDARY. This is a DELIBERATE, DOCUMENTED EXCEPTION to "nothing
// automatic reads the raw record" (ARCHITECTURE.md → "One more automatic read: the Athar-matched IP
// promotion"; tests/analysis/forensicBoundary.test.ts enforces it). It stays narrow:
//   - it runs only for an IOC with a live suspicious Athar verdict whose matched rules were not acted
//     on yet, never for the case's own infrastructure;
//   - it reads the super-timeline only by the IOC's own linked ids (`get`) and by the store's text
//     query on the IP value, at most ATHAR_LINKED_IDS_MAX ids and ATHAR_SCAN_ROWS query rows, and
//     keeps a queried row only when a structured field links it (srcIp/dstIp, a decoded IOC);
//   - it promotes at most ATHAR_PROMOTE_MAX rows per IP, and the IP's Athar row says "N of M";
//   - no AI: it starts no synthesis (the conclusions are marked out of date, #1599) and the model
//     sees a promoted row only once it is in the forensic timeline.

import {
  atharTriggers,
  eventLinksIoc,
  planForensicRaise,
  planPromotion,
  ATHAR_PROMOTE_MAX,
  type AtharTrigger,
} from "../analysis/atharRaise.js";
import { buildAssetGraph } from "../analysis/assetGraph.js";
import { shortHost } from "../analysis/correlateHost.js";
import { stateEventResolver } from "../analysis/eventAliasLookup.js";
import { logActivity } from "../analysis/activityLog.js";
import type { ForensicEvent, InvestigationState } from "../analysis/stateTypes.js";
import type { AppOptions } from "./appOptions.js";
import { warnLine } from "../logging/serverLogger.js";

/** Rows of the store's text query scanned per IP at most; past it the total is a floor. */
export const ATHAR_SCAN_ROWS = 5_000;
const PAGE_ROWS = 500;

export interface AtharSeverityDeps {
  options: AppOptions;
  /** Serializes a case's load->save critical section. */
  runStateExclusive: <T>(caseId: string, fn: () => Promise<T>) => Promise<T>;
  /** The #1599 marker — what this step does instead of starting a synthesis. */
  markOutOfDate: (caseId: string, reason: string) => Promise<void>;
  now?: () => string;
}

export interface AtharStepOutcome {
  iocId: string;
  raised: number;
  promoted: number;
  total: number;
  totalIsLowerBound: boolean;
}

function hostNamesOf(state: InvestigationState): Set<string> {
  return new Set(
    buildAssetGraph(state)
      .assets.filter((a) => a.type === "host")
      .map((a) => shortHost(a.name)),
  );
}

/** Build the step. It never throws into its caller (an enrichment run): failures are logged. */
export function createAtharSeverityStep(deps: AtharSeverityDeps) {
  const { options, runStateExclusive } = deps;
  const now = deps.now ?? (() => new Date().toISOString());

  /** Re-check, on the state the write will use, that the trigger still stands. */
  function stillTriggers(state: InvestigationState, t: AtharTrigger): boolean {
    const ioc = state.iocs.find((i) => i.id === t.iocId);
    return Boolean(ioc && atharTriggers([ioc], hostNamesOf(state)).some((x) => x.key === t.key));
  }

  async function raise(caseId: string, t: AtharTrigger): Promise<number | null> {
    return runStateExclusive(caseId, async () => {
      const latest = await options.stateStore!.load(caseId);
      if (!stillTriggers(latest, t)) return null;
      const raised = planForensicRaise(latest.forensicTimeline, t);
      if (!raised.length) return 0;
      const byId = new Map(raised.map((e) => [e.id, e]));
      await options.stateStore!.save({
        ...latest,
        forensicTimeline: latest.forensicTimeline.map((e) => byId.get(e.id) ?? e),
        updatedAt: now(),
      });
      return raised.length;
    });
  }

  /** The linked super-timeline rows: by the IOC's own ids, and by structured fields on a text query. */
  async function linkedSuperRows(
    caseId: string,
    t: AtharTrigger,
  ): Promise<{ rows: ForensicEvent[]; cut: boolean }> {
    const store = options.superTimelineStore;
    if (!store) return { rows: [], cut: false };
    const rows = new Map<string, ForensicEvent>();
    for (const id of t.eventIds) {
      const row = await store.get(caseId, id);
      if (row) rows.set(row.id, row);
    }
    let offset = 0;
    let cut = false;
    while (offset < ATHAR_SCAN_ROWS) {
      const page = await store.query(caseId, { search: t.value, offset, limit: PAGE_ROWS });
      for (const r of page.events) if (eventLinksIoc(r, t)) rows.set(r.id, r);
      offset += page.events.length;
      if (page.events.length < PAGE_ROWS || offset >= page.total) break;
      if (offset >= ATHAR_SCAN_ROWS) cut = true;
    }
    return { rows: [...rows.values()], cut: cut || t.idsCut };
  }

  async function promote(caseId: string, t: AtharTrigger) {
    const { rows, cut } = await linkedSuperRows(caseId, t);
    const state = await options.stateStore!.load(caseId);
    const resolve = stateEventResolver(state);
    const live = new Set(state.forensicTimeline.map((e) => e.id));
    // A raw row whose event the case already holds (its own id, or folded into another) is not a
    // candidate: that event is in the forensic timeline and was raised there instead.
    const held = new Set(rows.filter((r) => live.has(resolve(r.id))).map((r) => r.id));
    const plan = planPromotion(rows, held, ATHAR_PROMOTE_MAX - t.alreadyPromoted);
    if (!plan.rows.length || !options.pipeline) return { added: 0, total: plan.total, cut };
    const { outcome } = await options.pipeline.promoteSuperTimelineWithOutcome(caseId, plan.rows, {
      importedAt: now(),
      intent: "athar",
      tagById: Object.fromEntries(plan.rows.map((r) => [r.id, [t.marker]])),
      note: (o) =>
        o.added.length
          ? `Athar: promoted ${o.added.length} of ${t.alreadyPromoted + plan.total}${cut ? "+" : ""} linked raw event(s) for ${t.value} at Medium ${t.marker}`
          : "",
    });
    return { added: outcome.added.length, total: plan.total, cut };
  }

  async function record(caseId: string, t: AtharTrigger, o: AtharStepOutcome): Promise<void> {
    await runStateExclusive(caseId, async () => {
      const latest = await options.stateStore!.loadOverview(caseId);
      const iocs = latest.iocs.map((i) =>
        i.id === t.iocId
          ? {
              ...i,
              atharEvents: {
                key: t.key,
                raised: (i.atharEvents?.raised ?? 0) + o.raised,
                promoted: o.promoted,
                total: o.total,
                ...(o.totalIsLowerBound ? { totalIsLowerBound: true } : {}),
                at: now(),
              },
            }
          : i,
      );
      await options.stateStore!.saveOverview({ ...latest, iocs, updatedAt: now() });
    });
  }

  async function one(caseId: string, t: AtharTrigger): Promise<AtharStepOutcome | null> {
    const raised = await raise(caseId, t);
    if (raised === null) return null;
    const p = await promote(caseId, t);
    const outcome: AtharStepOutcome = {
      iocId: t.iocId,
      raised,
      promoted: t.alreadyPromoted + p.added,
      total: t.alreadyPromoted + p.total,
      totalIsLowerBound: p.cut,
    };
    if (raised || p.added) {
      await deps.markOutOfDate(caseId, "an Athar match raised or promoted events");
      void logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: "triage",
        action: "athar-raise",
        detail: `Athar match on ${t.value}: ${raised} event(s) raised to High, ${p.added} of ${outcome.total}${p.cut ? "+" : ""} raw event(s) promoted at Medium`,
      });
    }
    // Written last: a run that failed above is finished by the next enrichment.
    await record(caseId, t, outcome);
    return outcome;
  }

  /** Act on every IOC of the case whose suspicious Athar verdict was not acted on yet. */
  return async function atharAfterEnrich(caseId: string): Promise<AtharStepOutcome[]> {
    if (!options.stateStore) return [];
    const out: AtharStepOutcome[] = [];
    try {
      // The overview first (#1887): the whole case is loaded only when some IOC may trigger.
      const overview = await options.stateStore.loadOverview(caseId);
      if (!atharTriggers(overview.iocs, new Set()).length) return [];
      const state = await options.stateStore.load(caseId);
      for (const t of atharTriggers(state.iocs, hostNamesOf(state))) {
        const o = await one(caseId, t);
        if (o) out.push(o);
      }
      if (out.length) options.onStateChanged?.(caseId);
    } catch (err) {
      warnLine(`[athar] ${caseId}: severity step failed: ${(err as Error).message}`);
    }
    return out;
  };
}

export type AtharAfterEnrich = ReturnType<typeof createAtharSeverityStep>;
