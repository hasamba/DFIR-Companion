import { abortError } from "../abortable.js";
import { filterFalsePositiveEvents } from "../falsePositive.js";
import { activeAiPreview, rethrowIfAiPreview } from "./aiPreviewScope.js";
import type { HostAliasIndex } from "../hostAlias.js";
import { loadDistinctBareHosts } from "../hostDuplicateDismissals.js";
import { loadHostAliasIndex, type CaseStateReader } from "../hostScopeLoad.js";
import { rankConnectiveIocs } from "../iocAnchors.js";
import { isPendingLabRow } from "../labIntel.js";
import { filterEventsByScope, hasScope, NO_SCOPE, type ScopeWindow } from "../scope.js";
import {
  buildSecondLookPlan,
  buildSecondLookRequests,
  collectionLeadDetails,
  createSecondLookResolver,
  deriveWindow,
  summarizeSecondLook,
  type SecondLookPlan,
  type SecondLookRequest,
  type SecondLookResolution,
} from "../secondLook.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import type { SuperWindowPage, SuperWindowPageQuery } from "../superWindowPage.js";
import { orWarn, type SecondLookMeta } from "../synthMeta.js";
import type { LeadOrigin } from "../collectionLead.js";
import { secondLookPreviewCacheFor, secondLookPreviewKey } from "./secondLookPreviewCache.js";
import { presidioPreflight } from "./runPreflight.js";
import { synthesize, type SynthesisContext } from "./synthesis.js";

/**
 * The second look (investigation-guidance #11), as an analyst-pressed button (#1554).
 *
 * It re-queries the COMPLETE raw record — the super-timeline plus the scoped events the synthesis
 * sampler omitted — for the terms the case's OPEN questions imply, promotes the matches into the
 * forensic timeline with provenance tags, and re-synthesises so the conclusions fold them in. A
 * request that matches nothing anywhere is recorded as a collection lead: a blind spot the analyst
 * can task around.
 *
 * WHY IT IS NO LONGER AUTOMATIC. This sweep is the only path that WRITES to the forensic record
 * without anybody asking for it, and it used to run at the tail of every synthesis. An automatic
 * writer to the evidence record is the one thing a forensic tool should not have: the analyst could
 * not see what it was about to promote, could not decline it, and could not tell an import's rows
 * from a sweep's. Now they press it, after a preview that counts exactly what it would do.
 *
 * It sits in its own module rather than inside ai/synthesis.ts for the reason deepPassRun.ts gives,
 * and for the same shape of dependency: the second look calls synthesis, synthesis knows nothing
 * about the second look. Filing it here keeps that direction visible and the import graph acyclic —
 * and synthesis.ts, at 780-odd of its 800 lines, has no room for it in any case.
 *
 * THE SWEEP ITSELF MAKES ZERO AI CALLS. It is a deterministic keyword search over the raw record.
 * Only the optional re-synthesis costs anything.
 */

/** Connective IOCs mined into requests — the same bound the automatic sweep used. */
const MAX_CONNECTIVE_IOCS = 5;

/** Collection leads carried on the synth-meta card and into the report. */
const MAX_LEADS = 10;

/**
 * Rows read per super-timeline page (#3290) — the store's own largest page, so asking for more is
 * pointless and asking for less only costs round trips.
 */
export const SECOND_LOOK_PAGE_ROWS = 10_000;

/**
 * The most super-timeline rows one sweep reads from the active window (#3290). Equal to the default
 * DFIR_SUPERTIMELINE_MAX, so a case at the default cap is always searched whole. Only a case whose
 * cap was raised above it can be cut short, and then the sweep says so rather than calling a request
 * that matched nothing in the rows it read a blind spot.
 */
export const SECOND_LOOK_ROW_BUDGET = 100_000;

/**
 * How much of the active window a sweep read: rows read, against the rows the window holds. The
 * total is counted on the first page, so `changedDuringRead` says the raw timeline's rows changed
 * before the last page: a row written behind the cursor was never read, whatever the counts say.
 */
export interface SecondLookCoverage {
  searchedRows: number;
  windowRows: number;
  changedDuringRead?: true;
}

/** Second look needs everything synthesis needs: it ends by calling it. */
export type SecondLookContext = SynthesisContext;

/** What a sweep WOULD do, counted without writing anything. */
export interface SecondLookPreview {
  /** False when the case has no super-timeline — there is no raw record to re-query. */
  configured: boolean;
  hypotheses: number; // open hypotheses that became a search
  questions: number; // unknown/partial key questions with a collect target
  iocs: number; // top connective indicators
  modelRequests: number; // the model's own persisted evidence requests
  requests: number; // total searches, after dedupe
  wouldPromote: number; // rows this sweep would put on the forensic timeline
  leads: string[]; // reasons of the searches that matched nothing anywhere
  truncated: boolean; // the sweep cap would hold promotable rows back
  shapeHeld: number; // rows the per-shape cap would hold back as near-duplicates
  searchedRows?: number; // #3290: super-timeline rows of the window read; absent when nothing was searched
  windowRows?: number; // #3290: super-timeline rows the window holds
  changedDuringRead?: true; // #3290: the raw timeline changed between the first and last page
}

/** What a sweep DID. */
export interface SecondLookRunResult {
  promoted: number;
  leads: string[];
  summary: string;
  resynthesized: boolean;
  shapeCapped: number;
  truncated: boolean;
  searchedRows?: number; // #3290, as on the preview
  windowRows?: number;
  changedDuringRead?: true;
}

/**
 * The explicit scope when the analyst set one, else the span of the dated in-scope events. Bounds
 * the raw re-query so a huge super-timeline is searched only over the incident window.
 */
function activeWindow(scope: ScopeWindow, scopedEvents: ForensicEvent[]): { from?: string; to?: string } {
  return hasScope(scope)
    ? { from: scope.start ?? undefined, to: scope.end ?? undefined }
    : deriveWindow(scopedEvents);
}

/**
 * What the sweep reads: a lean, keyset read of the window (#3345), and the store's row-content
 * version (#3290), which moves only when a row is inserted, rewritten or deleted.
 */
export interface SecondLookWindowSource {
  windowPage(caseId: string, q: SuperWindowPageQuery): Promise<SuperWindowPage>;
  meta?(caseId: string): Promise<{ version: string }>;
}

export interface SecondLookWindowReadOptions {
  pageRows?: number;
  rowBudget?: number;
  signal?: AbortSignal;
}

/**
 * Every super-timeline row in the active window, page by page, up to the row budget (#3290), each
 * page handed to `onPage` and then dropped (#3345).
 *
 * One query with no limit is answered with the store's default 500-row page — the EARLIEST 500 rows
 * of the window — and the sweep used to treat that page as the whole window. Pages follow the store's
 * cursor, however many rows it returned (the store clamps a page silently), stop on an empty page (a
 * stub or a shrinking store must not loop) and check for a cancel between pages (#2128, #2425).
 * `searchedRows` counts raw store rows, before any dedupe or filter, so it compares like for like
 * with the total. The caller keeps what it needs of a page; this function keeps none of it, so a
 * 100,000-row window is never in memory at once.
 */
export async function readSecondLookWindow(
  store: SecondLookWindowSource,
  caseId: string,
  window: { from?: string; to?: string },
  onPage: (rows: readonly ForensicEvent[]) => void,
  opts: SecondLookWindowReadOptions = {},
): Promise<SecondLookCoverage> {
  const pageRows = opts.pageRows ?? SECOND_LOOK_PAGE_ROWS;
  const budget = opts.rowBudget ?? SECOND_LOOK_ROW_BUDGET;
  let searched = 0;
  let total = 0;
  let cursor: SuperWindowPageQuery["cursor"] = null;
  const version = await store.meta?.(caseId).then((m) => m.version);
  while (searched < budget) {
    if (opts.signal?.aborted) throw abortError();
    const limit = Math.min(pageRows, budget - searched);
    const page = await store.windowPage(caseId, { from: window.from, to: window.to, cursor, limit });
    if (page.total !== undefined) total = page.total;
    searched += page.events.length;
    if (page.events.length) onPage(page.events);
    cursor = page.nextCursor;
    if (!page.events.length || !cursor) break;
  }
  const coverage = { searchedRows: searched, windowRows: Math.max(total, searched) };
  // #3290: a write between pages may sit behind the cursor; then the read is not the whole window.
  const moved = version !== undefined && (await store.meta?.(caseId))?.version !== version;
  return moved ? { ...coverage, changedDuringRead: true } : coverage;
}

/** The disclosure for a read cut short (#3290), or "" when the whole window was read. */
export function secondLookCoverageNote(c: SecondLookCoverage | undefined): string {
  if (!c) return "";
  const n = (v: number): string => v.toLocaleString("en-US");
  const notes = [
    ...(c.searchedRows < c.windowRows
      ? [`searched only the first ${n(c.searchedRows)} of ${n(c.windowRows)} raw rows in the window`]
      : []),
    ...(c.changedDuringRead ? ["the raw timeline changed during the search"] : []),
  ];
  return notes.join("; ");
}

/**
 * The lead words carried on the synth-meta card and into the report. A read cut short turns a lead
 * from "nothing anywhere" into "nothing in the rows read", and the words must say which (#3290).
 */
export function secondLookLeadReasons(
  plan: Pick<SecondLookPlan, "leads">,
  coverage?: SecondLookCoverage,
): string[] {
  const note = secondLookCoverageNote(coverage);
  return plan.leads.map((l) => (note ? `${l.reason} (no match; ${note})` : l.reason)).slice(0, MAX_LEADS);
}

/** What the sweep resolves against, besides the window it reads. */
export interface SecondLookWindowInput {
  requests: readonly SecondLookRequest[];
  omitted: readonly ForensicEvent[]; // the scoped events the sampler left out of the prompt
  forensicEventIds: ReadonlySet<string>;
  distinctBareHosts?: ReadonlySet<string>; // the analyst's "different hosts" decisions (#3250)
  signal?: AbortSignal;
  read?: SecondLookWindowReadOptions; // page size and row budget; tests only
}

/**
 * Resolve the requests against the pool the second look searches: the scoped events the sampler
 * OMITTED from the prompt, then the super-timeline rows inside the active window, deduped by id —
 * matched page by page as the window is read, never collected first (#3345).
 *
 * A super row that is a copy of a forensic event shares its id, so the `forensicEventIds` check
 * correctly marks it non-promotable — only genuinely-new raw rows are ever promoted. The first row
 * with an id wins, as it did when the pool was one map; a super row repeated across pages is skipped.
 */
export async function resolveSecondLookWindow(
  superStore: SecondLookWindowSource,
  caseId: string,
  window: { from?: string; to?: string },
  input: SecondLookWindowInput,
): Promise<{ resolutions: SecondLookResolution[]; coverage: SecondLookCoverage }> {
  const resolver = createSecondLookResolver(
    input.requests,
    input.forensicEventIds,
    {},
    input.distinctBareHosts,
  );
  const seen = new Set<string>();
  // A pending lab row (sandbox behaviour nobody promoted) is out of the pool ENTIRELY — not just
  // out of the promotable subset. It may not be promoted, and it may not satisfy a request either:
  // a request whose only match is hidden lab evidence still needs a collection lead. A lab row the
  // analyst promoted is in the forensic timeline by their choice and may match (#932 item 5 part B).
  // It does not claim its id, exactly as it never entered the old pool's map.
  const feed = (rows: readonly ForensicEvent[]): void => {
    const fresh = rows.filter((e) => {
      if (seen.has(e.id) || isPendingLabRow(e)) return false;
      seen.add(e.id);
      return true;
    });
    if (fresh.length) resolver.add(fresh);
  };
  feed(input.omitted);
  const coverage = await readSecondLookWindow(superStore, caseId, window, feed, {
    ...input.read,
    ...(input.signal ? { signal: input.signal } : {}),
  });
  return { resolutions: resolver.finish(), coverage };
}

interface SweptCase {
  state: InvestigationState;
  requests: SecondLookRequest[];
  plan: SecondLookPlan;
  origin?: LeadOrigin; // #3212: the synthesis whose questions/requests were searched
  coverage?: SecondLookCoverage; // #3290: absent when there was nothing to search for
}

/** Everything the sweep resolves against, read and built but not yet searched (#3351). */
interface PreparedSweep {
  state: InvestigationState;
  requests: SecondLookRequest[];
  window: { from?: string; to?: string };
  scopedEvents: ForensicEvent[];
  distinctBareHosts?: Set<string>; // the analyst's "different hosts" decisions (#3250)
  origin?: LeadOrigin;
}

/**
 * A case reader that can also name the case's exact read revision (#3351) — the GET's shared
 * case-open reader (routes/caseOpenState.ts). Only the preview is handed one; the run never is.
 */
export interface SecondLookPreviewReader extends CaseStateReader {
  readRevision?(caseId: string): Promise<string | null>;
}

// #3212: read with the requests, BEFORE the sweep — a re-synthesis after it must not claim its leads.
function originOf(
  meta: { lastSynthesizedAt?: string; synthModel?: string } | undefined,
): LeadOrigin | undefined {
  if (!meta?.lastSynthesizedAt) return undefined;
  return {
    synthesizedAt: meta.lastSynthesizedAt,
    ...(meta.synthModel ? { synthModel: meta.synthModel } : {}),
  };
}

/**
 * Read the case and build the requests — the first half of the sweep. Nothing here writes, and
 * nothing here reads the super-timeline: that is resolveSweep's half.
 *
 * Returns null when the case has no super-timeline, which is "there is nothing to re-query", not an
 * error. The scoped events are every in-scope event on purpose: decoupled from a synthesis run there
 * is no prompt to subtract, so every in-scope event joins the pool. None of them is promotable — they
 * are already in the forensic timeline — but they can SATISFY a request, and a request whose evidence
 * is already in hand must not be reported to the analyst as a blind spot.
 */
async function prepareSweep(
  ctx: SecondLookContext,
  caseId: string,
  signal: AbortSignal | undefined,
  reader: CaseStateReader,
): Promise<PreparedSweep | null> {
  if (!ctx.opts.superTimelineStore) return null;
  const state = await reader.load(caseId, { signal });
  const markers = ctx.opts.falsePositiveStore ? await ctx.opts.falsePositiveStore.load(caseId) : [];
  const scope = ctx.opts.scopeStore ? await ctx.opts.scopeStore.load(caseId) : NO_SCOPE;
  const scopedEvents = filterFalsePositiveEvents(filterEventsByScope(state.forensicTimeline, scope), markers);
  const aliasIndex: HostAliasIndex = await loadHostAliasIndex(
    {
      ...(ctx.opts.assetOverridesStore ? { assetOverrides: ctx.opts.assetOverridesStore } : {}),
      ...(ctx.opts.velociraptorClientStore ? { fleet: ctx.opts.velociraptorClientStore } : {}),
    },
    caseId,
  );
  const window = activeWindow(scope, scopedEvents);
  const meta = await ctx.opts.synthMetaStore?.load(caseId);

  const requests = buildSecondLookRequests({
    hypotheses: ctx.opts.hypothesisStore ? await ctx.opts.hypothesisStore.load(caseId) : [],
    iocValueById: new Map(state.iocs.map((i) => [i.id, i.value] as const)),
    keyQuestions: state.keyQuestions,
    connectiveIocs: rankConnectiveIocs(state, scopedEvents, { max: MAX_CONNECTIVE_IOCS, aliasIndex }),
    // Persisted by the last synthesis (#1554). Before that it was a closure value on the synthesis
    // call, so the button — running in a different request, minutes later — would have seen nothing.
    ...(meta?.modelEvidenceRequests ? { modelRequests: meta.modelEvidenceRequests } : {}),
    window,
  });
  const origin = originOf(meta);
  // Nothing to search for: no host decisions to read either.
  const distinctBareHosts = requests.length
    ? await loadDistinctBareHosts(ctx.opts.hostDuplicateDismissalStore, caseId)
    : undefined;
  return {
    state,
    requests,
    window,
    scopedEvents,
    ...(distinctBareHosts ? { distinctBareHosts } : {}),
    ...(origin ? { origin } : {}),
  };
}

/**
 * Resolve the prepared requests against the raw record and plan the promotions — and stop there.
 * Nothing here writes: both entry points share it, and the preview is only a preview because this
 * function is where the sweep ends.
 */
async function resolveSweep(
  ctx: SecondLookContext,
  caseId: string,
  prepared: PreparedSweep,
  signal?: AbortSignal,
): Promise<SweptCase> {
  const { state, requests, origin } = prepared;
  // Nothing to search for. Skip the super-timeline read entirely rather than scan it for no terms.
  if (!requests.length) return { state, requests, plan: buildSecondLookPlan([]), origin };
  // A departed preview client, or a cancelled run (#2425), skips the super-timeline read (#2128).
  if (signal?.aborted) throw abortError();
  // No prompt to subtract (see prepareSweep): every in-scope event is in the pool.
  const { resolutions, coverage } = await resolveSecondLookWindow(
    ctx.opts.superTimelineStore!,
    caseId,
    prepared.window,
    {
      requests,
      omitted: prepared.scopedEvents,
      forensicEventIds: new Set(state.forensicTimeline.map((e) => e.id)),
      // The analyst's "different hosts" decisions bound a host restriction too (#3250).
      ...(prepared.distinctBareHosts ? { distinctBareHosts: prepared.distinctBareHosts } : {}),
      ...(signal ? { signal } : {}),
    },
  );
  return { state, requests, plan: buildSecondLookPlan(resolutions), origin, coverage };
}

/** Prepare and resolve in one go: the run's sweep. Null when the case has no super-timeline. */
async function sweepCase(
  ctx: SecondLookContext,
  caseId: string,
  signal?: AbortSignal,
): Promise<SweptCase | null> {
  const prepared = await prepareSweep(ctx, caseId, signal, ctx.opts.stateStore);
  return prepared ? resolveSweep(ctx, caseId, prepared, signal) : null;
}

const countBy = (requests: readonly SecondLookRequest[], source: SecondLookRequest["source"]): number =>
  requests.filter((r) => r.source === source).length;

const notConfigured = (): SecondLookPreview => ({
  configured: false,
  hypotheses: 0,
  questions: 0,
  iocs: 0,
  modelRequests: 0,
  requests: 0,
  wouldPromote: 0,
  leads: [],
  truncated: false,
  shapeHeld: 0,
});

function previewOf(swept: SweptCase): SecondLookPreview {
  const { requests, plan, coverage } = swept;
  return {
    configured: true,
    hypotheses: countBy(requests, "hypothesis"),
    questions: countBy(requests, "question"),
    iocs: countBy(requests, "connective-ioc"),
    modelRequests: countBy(requests, "model"),
    requests: requests.length,
    wouldPromote: plan.promotions.length,
    leads: secondLookLeadReasons(plan, coverage),
    truncated: plan.truncated,
    shapeHeld: plan.shapeCapped,
    ...(coverage ?? {}),
  };
}

/** The reader's revision, or null when it has none or cannot tell: then nothing is cached. */
async function revisionOf(
  reader: SecondLookPreviewReader | undefined,
  caseId: string,
): Promise<string | null> {
  if (!reader?.readRevision) return null;
  try {
    return await reader.readRevision(caseId);
  } catch {
    return null;
  }
}

/**
 * A TRUE dry run: what pressing the button would promote, and what it would leave as a lead. A
 * paged, budget-bounded read of the window's super-timeline rows (#3290), no AI call, and `promoteSuperTimeline` is never reached — so the
 * forensic record is exactly as it was when this returns.
 *
 * #3351: the answer is kept, keyed on the case revision plus a hash of the built requests, so a
 * repeat with nothing changed does not read the window again (secondLookPreviewCache.ts). The
 * revision is taken BEFORE any input is read and again after the sweep; a write in between, an
 * abort, or a reader with no revision keeps nothing.
 */
export async function secondLookPreview(
  ctx: SecondLookContext,
  caseId: string,
  signal?: AbortSignal,
  reader?: SecondLookPreviewReader, // the GET's shared, read-only case-open state (#2126); the run loads its own
): Promise<SecondLookPreview> {
  const superStore = ctx.opts.superTimelineStore;
  if (!superStore) return notConfigured();
  const revision = await revisionOf(reader, caseId);
  const prepared = await prepareSweep(ctx, caseId, signal, reader ?? ctx.opts.stateStore);
  if (!prepared) return notConfigured();
  const cache = secondLookPreviewCacheFor<SecondLookPreview>(superStore);
  const key = revision === null ? null : secondLookPreviewKey(revision, prepared);
  const held = key === null ? undefined : cache.get(caseId, key);
  if (held) return held;
  const preview = previewOf(await resolveSweep(ctx, caseId, prepared, signal));
  // Kept only for a finished sweep that no write raced: the revision has not moved since before
  // the first input was read.
  if (key !== null && !signal?.aborted && (await revisionOf(reader, caseId)) === revision) {
    cache.set(
      caseId,
      key,
      Object.freeze({ ...preview, leads: Object.freeze([...preview.leads]) as string[] }),
    );
  }
  return preview;
}

/**
 * Run the sweep: promote what the plan selected, then re-synthesise so the conclusions account for
 * it. Returns null when the case has no super-timeline.
 *
 * `resynthesize` DEFAULTS TO TRUE, and the default is the point. Promoting evidence and leaving the
 * findings written before it arrived is a case whose conclusions silently disagree with its own
 * timeline; that must never be what happens by accident. The opt-out exists for the analyst who
 * wants to read the promoted rows first, or who does not want to spend the call right now.
 *
 * A sweep that promoted nothing never re-synthesises: there is no new evidence to fold in, and a
 * forced call would spend the analyst's money to reproduce the conclusions they already have.
 */
/**
 * The run's stop points (#2425). `signal` is the job's: the sweep stops on it, and so does the
 * re-synthesis. `guardWrite` wraps the promotion — the one write a cancel must never cut loose,
 * because a cancel frees the case's job slot at once; the route closes Cancel inside it and throws
 * if a cancel already landed. `onPromotionStarted` fires (with the planned count) just before the
 * promotion's write begins, so the caller treats even a promotion that threw after saving as having
 * changed the record.
 */
export interface SecondLookRunOptions {
  resynthesize?: boolean;
  signal?: AbortSignal;
  guardWrite?: <T>(write: () => Promise<T>) => Promise<T>;
  onPromotionStarted?: (count: number) => void;
  /** Asked inside the promotion's state lock; throws when the case may no longer be written. */
  assertWritable?: () => Promise<void>;
}

export async function secondLookRun(
  ctx: SecondLookContext,
  caseId: string,
  opts: SecondLookRunOptions = {},
): Promise<SecondLookRunResult | null> {
  // #4168: before anything is promoted, so a run whose re-synthesis cannot finish changes no evidence.
  if (opts.resynthesize !== false) await presidioPreflight(ctx, caseId, opts.signal);
  const swept = await sweepCase(ctx, caseId, opts.signal);
  if (!swept) return null;
  const { requests, plan, origin, coverage } = swept;
  const coverageNote = secondLookCoverageNote(coverage);
  if (opts.signal?.aborted) throw abortError(); // the last stop point before the record changes

  const meta = (): SecondLookMeta => ({
    promoted: plan.promotions.length,
    requests: requests.length,
    matched: plan.resolutions.filter((r) => r.matchedEventIds.length > 0).length,
    leads: secondLookLeadReasons(plan, coverage),
    summary: coverageNote ? `${summarizeSecondLook(plan)} (${coverageNote})` : summarizeSecondLook(plan),
    at: new Date().toISOString(),
    leadDetails: collectionLeadDetails(plan.leads),
    ...(origin ? { origin } : {}),
    ...(coverage ?? {}),
  });

  // Promotion changed the in-scope timeline → the synthHash differs → this re-synthesis really runs
  // rather than being skipped as unchanged. It sweeps nothing of its own: synthesis no longer has a
  // sweep, which is what makes one press mean exactly one sweep.
  const wantsResynthesis = opts.resynthesize !== false && plan.promotions.length > 0;
  let promotionStarted = false;
  try {
    if (plan.promotions.length) {
      const guard = opts.guardWrite ?? (<T>(write: () => Promise<T>) => write());
      await guard(() =>
        ctx.promoteSuperTimeline(caseId, plan.promotions, {
          intent: "second-look",
          importedAt: new Date().toISOString(),
          tagById: plan.tagById,
          // Asked inside the state lock. The promotion has started only once the case may be written.
          assertWritable: async () => {
            await opts.assertWritable?.();
            promotionStarted = true;
            opts.onPromotionStarted?.(plan.promotions.length);
          },
          note: `Second look: promoted ${plan.promotions.length} raw event(s) matching open questions`,
        }),
      );
    }
    if (wantsResynthesis) {
      await synthesize(ctx, caseId, { force: true, ...(opts.signal ? { signal: opts.signal } : {}) });
    }
  } catch (err) {
    rethrowIfAiPreview(err); // a preview records nothing (#2491)
    // #2425: rows may be promoted (even a promotion that threw after saving) but the run did not
    // finish: the promotion's tail or the re-synthesis failed, stopped at an analyst gate, or was
    // cancelled. The sweep still happened, so its record — and the leads the report reads from it —
    // is kept. Best effort: the run's own error is what the caller must see.
    if (promotionStarted) {
      await ctx.opts.synthMetaStore?.recordSecondLook(caseId, meta()).catch(() => undefined);
    }
    throw err;
  }

  // AFTER the re-synthesis, which rewrites the synth-meta document wholesale. Recording the sweep
  // first would hand the re-synthesis a card to overwrite, and reportWriter.ts reads these leads
  // straight out of that file — a lost merge drops them from the REPORT, not just from a card.
  const recorded = meta();
  // A preview records nothing (#2491): with nothing to promote no model call stopped it (#3789).
  const card = activeAiPreview() ? undefined : ctx.opts.synthMetaStore;
  if (card)
    await orWarn(card, caseId, "the second-look sweep record", card.recordSecondLook(caseId, recorded));

  return {
    promoted: recorded.promoted,
    leads: recorded.leads,
    summary: recorded.summary,
    resynthesized: wantsResynthesis,
    shapeCapped: plan.shapeCapped,
    truncated: plan.truncated,
    ...(coverage ?? {}),
  };
}
