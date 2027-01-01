// The served-location fetch promotion (#3921): bring a declared web server's successful fetches of the
// Web Data Exposure panel's listed resources up from the super-timeline at Low. The rules are in
// servedFetchPlan.ts; this module does the reads and the write.
//
// THE FORENSIC / SUPER-TIMELINE BOUNDARY (ARCHITECTURE.md → "The served-location fetch promotion";
// tests/analysis/forensicBoundary.test.ts enforces it). Two triggers, both named:
//   - the analyst declares a served location: an analyst-initiated promotion, like explainEvent;
//   - an import settles on a case that has served locations and it is an access log (new fetches) or
//     it added file evidence under a declared root on that host (a new listed resource, #3931): an
//     automatic, keyed read, like the Athar and S3 precursor promotions. Any other import stops after
//     the location list and a scan of its own added rows.
// It stays narrow either way:
//   - it reads the super-timeline only through the store's text query, keyed on a listed resource's
//     file name, at most SERVED_KEYS_MAX names and SERVED_SCAN_ROWS rows per name, and keeps a row
//     only when the panel's own path contract maps it to a listed resource (servedFetchPlan.ts);
//   - it promotes at most SERVED_PROMOTE_MAX rows per action, through the new-rows-only path, so a
//     repeated declaration promotes nothing twice; what it left behind is recorded on the location
//     and shown in the panel;
//   - no AI: it starts no synthesis, and the model sees a promoted row only once it is in the
//     forensic timeline.

import {
  fetchedResource,
  listedResources,
  planServedPromotion,
  servedFetchMarker,
  SERVED_KEYS_MAX,
  SERVED_PROMOTE_MAX,
  SERVED_SCAN_ROWS,
} from "./servedFetchPlan.js";
import type { ServedLocation } from "./servedLocation.js";
import { fileEvidenceUnder } from "./servedExposure.js";
import { stateEventResolver } from "./eventAliasLookup.js";
import { logActivity, type ActivityLogStore } from "./activityLog.js";
import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import type { SuperQuery, SuperQueryResult } from "./superTimeline.js";
import type { PromotionOptions } from "./ingest/timelineImports.js";
import type { PromotionOutcome } from "./ingest/promotionOutcome.js";
import { warnLine } from "../logging/serverLogger.js";

const PAGE_ROWS = 500;

type FetchRecord = NonNullable<ServedLocation["fetchPromotion"]>;

/** What the step reads and writes — AppOptions satisfies it. */
export interface ServedFetchDeps {
  stateStore?: { load(caseId: string): Promise<InvestigationState> };
  superTimelineStore?: { query(caseId: string, q: SuperQuery): Promise<SuperQueryResult> };
  servedLocationStore?: {
    load(caseId: string): Promise<ServedLocation[]>;
    recordFetchPromotion(caseId: string, byId: ReadonlyMap<string, FetchRecord>): Promise<void>;
  };
  pipeline?: {
    promoteSuperTimelineWithOutcome(
      caseId: string,
      rows: ForensicEvent[],
      opts: PromotionOptions,
    ): Promise<{ outcome: PromotionOutcome }>;
  };
  activityLogStore?: ActivityLogStore;
  onActivity?: (caseId: string) => void;
}

export interface ServedFetchOutcome {
  promoted: number;
  locations: {
    id: string;
    host: string;
    urlPrefix: string;
    promoted: number;
    eligible: number;
    cut?: string;
  }[];
}

interface StepOptions {
  /** The locations to act on; default: every location the case declares. */
  locations?: readonly ServedLocation[];
  trigger: "declared" | "import";
  now?: string;
  /** Test seam: the per-action promotion cap. */
  promoteMax?: number;
}

interface Budget {
  rows: number;
  keys: number;
}

/** Candidate rows per listed resource, from keyed text queries; and what stopped the search, if anything. */
async function candidatesFor(
  deps: Required<Pick<ServedFetchDeps, "superTimelineStore">>,
  caseId: string,
  location: ServedLocation,
  held: (id: string) => boolean,
  budget: Budget,
  state: InvestigationState,
): Promise<{ byResource: Map<string, ForensicEvent[]>; cuts: string[] }> {
  const store = deps.superTimelineStore;
  const { keys, terms } = listedResources(state, location);
  const byResource = new Map<string, ForensicEvent[]>();
  const seen = new Set<string>();
  const cuts: string[] = [];
  const searched = terms.slice(0, budget.keys);
  budget.keys -= searched.length;
  if (searched.length < terms.length)
    cuts.push(`${terms.length - searched.length} resource name(s) not searched (limit ${SERVED_KEYS_MAX})`);
  for (const term of searched) {
    const first = await store.query(caseId, { search: term, offset: 0, limit: 1 });
    if (first.total > SERVED_SCAN_ROWS)
      cuts.push(`only the first ${SERVED_SCAN_ROWS} rows matching "${term}" were read`);
    const end = Math.min(first.total, SERVED_SCAN_ROWS);
    for (let offset = 0; offset < end;) {
      const page = await store.query(caseId, { search: term, offset, limit: PAGE_ROWS });
      for (const r of page.events) {
        const k = fetchedResource(location, keys, r);
        if (!k || seen.has(r.id) || held(r.id)) continue;
        seen.add(r.id);
        byResource.set(k, [...(byResource.get(k) ?? []), r]);
      }
      if (!page.events.length) break;
      offset += page.events.length;
    }
  }
  return { byResource, cuts };
}

const sameRecord = (a: FetchRecord | undefined, b: FetchRecord): boolean =>
  a
    ? a.promoted === b.promoted && a.eligible === b.eligible && (a.cut ?? "") === (b.cut ?? "")
    : !b.promoted && !b.eligible && !b.cut;

/** The import kinds that carry web-server access-log rows: these always trigger the promotion. */
export const SERVED_FETCH_IMPORT_KINDS: ReadonlySet<string> = new Set(["combinedlog"]);

/** What an import tail knows about the import that settled. */
export interface SettledImport {
  kind?: string;
  /** The rows the import added to the forensic timeline, read on demand (keyed by id, no state load). */
  added?: () => Promise<readonly ForensicEvent[]>;
}

/**
 * The import trigger, after an import settles on a case that declares served locations. It runs for
 * an access log (new fetches), or when an added row is file evidence under a declared root on that
 * location's host (a new listed resource, #3931) — then only for the locations it touched. Any other
 * import costs the location-list read and a scan of its own added rows: no state load, no
 * super-timeline read, no write.
 */
export async function promoteServedFetchesAfterImport(
  deps: ServedFetchDeps,
  caseId: string,
  imported: SettledImport,
): Promise<ServedFetchOutcome | null> {
  try {
    const declared = deps.servedLocationStore ? await deps.servedLocationStore.load(caseId) : [];
    if (!declared.length) return null;
    if (imported.kind && SERVED_FETCH_IMPORT_KINDS.has(imported.kind))
      return await promoteServedFetches(deps, caseId, { trigger: "import", locations: declared });
    const added = imported.added ? await imported.added() : [];
    const locations = declared.filter((l) => added.some((e) => fileEvidenceUnder(l, e) !== null));
    if (!locations.length) return null;
    return await promoteServedFetches(deps, caseId, { trigger: "import", locations });
  } catch (err) {
    warnLine(`[served-fetch] ${caseId}: import trigger failed: ${(err as Error).message}`);
    return null;
  }
}

/**
 * Promote the successful fetches of listed resources for the case's served locations. Never throws
 * into its caller (a declaration or an import tail): null when the stores are not wired or the case
 * declares no location.
 */
export async function promoteServedFetches(
  deps: ServedFetchDeps,
  caseId: string,
  opts: StepOptions,
): Promise<ServedFetchOutcome | null> {
  try {
    return await promoteUnguarded(deps, caseId, opts);
  } catch (err) {
    warnLine(`[served-fetch] ${caseId}: promotion failed: ${(err as Error).message}`);
    return null;
  }
}

async function promoteUnguarded(
  deps: ServedFetchDeps,
  caseId: string,
  opts: StepOptions,
): Promise<ServedFetchOutcome | null> {
  const { stateStore, superTimelineStore, servedLocationStore, pipeline } = deps;
  if (!stateStore || !superTimelineStore || !servedLocationStore || !pipeline) return null;
  const locations = opts.locations ?? (await servedLocationStore.load(caseId));
  if (!locations.length) return null;
  const now = opts.now ?? new Date().toISOString();
  const state = await stateStore.load(caseId);
  const resolve = stateEventResolver(state);
  const live = new Set(state.forensicTimeline.map((e) => e.id));
  const run: Run = {
    caseId,
    state,
    now,
    cap: opts.promoteMax ?? SERVED_PROMOTE_MAX,
    held: (id) => live.has(resolve(id)) || live.has(id),
    budget: { rows: opts.promoteMax ?? SERVED_PROMOTE_MAX, keys: SERVED_KEYS_MAX },
  };
  const out: ServedFetchOutcome = { promoted: 0, locations: [] };
  const records = new Map<string, FetchRecord>();
  for (const location of locations) {
    const one = await oneLocation({ superTimelineStore, pipeline }, run, location);
    for (const id of one.added) live.add(id);
    run.budget.rows -= one.added.length;
    out.promoted += one.added.length;
    const { cut } = one;
    const record: FetchRecord = {
      at: now,
      promoted: one.added.length,
      eligible: one.eligible,
      ...(cut ? { cut } : {}),
    };
    if (opts.trigger === "declared" || !sameRecord(location.fetchPromotion, record))
      records.set(location.id, record);
    out.locations.push({
      id: location.id,
      host: location.host,
      urlPrefix: location.urlPrefix || "/",
      promoted: one.added.length,
      eligible: one.eligible,
      ...(cut ? { cut } : {}),
    });
  }
  await servedLocationStore.recordFetchPromotion(caseId, records);
  logOutcome(deps, caseId, out);
  return out;
}

interface Run {
  caseId: string;
  state: InvestigationState;
  now: string;
  cap: number;
  held: (id: string) => boolean;
  budget: Budget;
}

/** One location: search, plan, promote. `eligible` excludes rows a concurrent promotion landed first. */
async function oneLocation(
  deps: Required<Pick<ServedFetchDeps, "superTimelineStore" | "pipeline">>,
  run: Run,
  location: ServedLocation,
): Promise<{ added: string[]; eligible: number; cut?: string }> {
  const { byResource, cuts } = await candidatesFor(
    deps,
    run.caseId,
    location,
    run.held,
    run.budget,
    run.state,
  );
  const plan = planServedPromotion(byResource, run.budget.rows);
  if (plan.rows.length < plan.eligible) cuts.unshift(`cap of ${run.cap} per action`);
  const cut = cuts.length ? cuts.join("; ") : undefined;
  if (!plan.rows.length) return { added: [], eligible: plan.eligible, ...(cut ? { cut } : {}) };
  const marker = servedFetchMarker(location);
  const heldNow = (o: PromotionOutcome) => o.alreadyPresent.length + o.duplicates.length;
  const { outcome } = await deps.pipeline.promoteSuperTimelineWithOutcome(run.caseId, plan.rows, {
    importedAt: run.now,
    intent: "served-location",
    tagById: Object.fromEntries(plan.rows.map((r) => [r.id, [marker]])),
    // The deterministic-raise marker the merge honours: a re-import restating Info keeps Low.
    records: Object.fromEntries(plan.rows.map((r) => [r.id, { taggerRaisedFrom: "Info" }])),
    note: (o) =>
      o.added.length
        ? `Served location ${location.host} ${location.urlPrefix || "/"}: promoted ${o.added.length} of ${plan.eligible - heldNow(o)} successful fetch(es) of listed resources at Low${cut ? ` (${cut})` : ""} ${marker}`
        : "",
  });
  return { added: outcome.added, eligible: plan.eligible - heldNow(outcome), ...(cut ? { cut } : {}) };
}

function logOutcome(deps: ServedFetchDeps, caseId: string, out: ServedFetchOutcome): void {
  const acted = out.locations.filter((l) => l.promoted || l.eligible);
  if (!acted.length) return;
  void logActivity(deps.activityLogStore, deps.onActivity, caseId, {
    category: "triage",
    action: "served-fetch-promote",
    actor: "",
    detail: acted
      .map(
        (l) =>
          `${l.host} ${l.urlPrefix}: ${l.promoted} of ${l.eligible} successful fetch(es) promoted at Low${l.cut ? ` (${l.cut})` : ""}`,
      )
      .join("; "),
    targetType: "served-location",
  });
}
