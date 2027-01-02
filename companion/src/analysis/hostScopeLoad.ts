import type { EditedAliasIndex } from "./assetOverrides.js";
import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import {
  buildHostAliasIndex,
  hostMergesFromAssetIds,
  type HostAliasIndex,
  type NearDuplicate,
} from "./hostAlias.js";
import { buildHostBindingIndex } from "./hostBinding.js";
import type { HostDuplicateDismissal } from "./hostDuplicateDismissals.js";
import {
  hostNamesFromAssets,
  hostNamesFromState,
  pendingNearDuplicates,
  pendingNetworkIdentityDuplicates,
} from "./hostDuplicateGate.js";
import {
  aggregateHostEvidence,
  collectRawHostEvidence,
  emptyRawHostEvidence,
  foldRawHostEvidence,
  overlayFindingLinks,
  withoutFindingLinks,
  type HostEvidenceMap,
  type RawHostEvidence,
} from "./hostScopeAggregate.js";
import { buildHostScopeLedger, type HostScopeLedger } from "./hostScope.js";
import { outOfScopeView, type OutOfScopeView } from "./hostScopeSpellings.js";
import type { HostScopeStore } from "./hostScopeStore.js";
import { tacticForTechniques, type IrisTactic } from "./mitreTactics.js";
import type { ScopeWindow } from "./scope.js";
import type { AssetOverrides } from "./assetOverrides.js";
import type { CaseFleetInventory } from "./velociraptorClientStore.js";
import { abortError } from "./abortable.js";
import { trackedWork } from "./pendingWork.js";
import {
  applyFalsePositive,
  falsePositiveEventIds,
  filterFalsePositiveEvents,
  type FalsePositiveMarker,
} from "./falsePositive.js";

// One place that turns the case's stores into a HostScopeLedger, so the route and the report writer
// derive it identically. Everything it needs is injected, which keeps the two callers from growing
// their own subtly different versions of the same derivation.

/** A whole-case read. The GET panels pass the shared, read-only one (routes/caseOpenState.ts, #2126). */
export interface CaseStateReader {
  load(caseId: string, opts?: { signal?: AbortSignal }): Promise<InvestigationState>;
}

export interface HostScopeSources {
  state: CaseStateReader & {
    /** Each distinct forensic host in the order of its first row — without reading the rows (#1874). */
    forensicHostsInOrder?(caseId: string): Promise<string[]>;
    /**
     * Every forensic row buildHostBindingIndex would index, in timeline order, without the whole-case
     * load (#3546, forensicLogonRead.ts; routes/caseOpenState.ts wires it for the GET, writePathLogonReader
     * for merge/dismiss/undo, #3562). Without it the panel reads `load`.
     */
    forensicLogonEvents?(caseId: string): Promise<ForensicEvent[]>;
  };
  superTimeline: HostEvidenceSource;
  decisions: Pick<HostScopeStore, "load">;
  scope?: { load(caseId: string): Promise<ScopeWindow> };
  assetOverrides?: { load(caseId: string): Promise<AssetOverrides> };
  fleet?: CaseFleetInventory;
  /** Pairs the analyst ruled out. Without it the ledger lists every near-duplicate, ruled out or not. */
  dismissals?: { load(caseId: string): Promise<readonly HostDuplicateDismissal[]> };
  /**
   * The analyst's false-positive marks (#3342). A marked event no longer raises a host's severity or
   * links it to a finding, and a marked finding no longer counts toward the case tactics. Without it
   * every mark is ignored. A read: pass FalsePositiveStore.peek, never the migrating load.
   */
  falsePositives?: { load(caseId: string): Promise<FalsePositiveMarker[]> };
}

/**
 * The state the scope ledger and its fingerprint judge: false-positive findings and IOCs dropped, and
 * false-positive forensic events filtered from a copy (#3342). The route's decision fingerprint reads
 * this too, so both agree on the case tactics.
 */
export function stateWithoutFalsePositives(
  state: InvestigationState,
  markers: FalsePositiveMarker[],
): InvestigationState {
  if (markers.length === 0) return state;
  return applyFalsePositive(
    { ...state, forensicTimeline: filterFalsePositiveEvents(state.forensicTimeline, markers) },
    markers,
  );
}

export interface HostEvidenceSource {
  eventBatches(caseId: string): AsyncGenerator<ForensicEvent[]>;
  // SuperTimelineStore's scan cache (#1881); a source without it scans on every call.
  memoizeScan?<T>(
    caseId: string,
    name: string,
    reduce: (batches: AsyncIterable<ForensicEvent[]>) => Promise<T>,
    opts?: { cacheable?: (value: T) => boolean; rows?: "hostEvidence" },
  ): Promise<T>;
}

// v2 (#3342): each cached asset also keeps its High/Critical row ids. v3 (#3363): and its linked
// row ids. A scan cached before either shape is never reused.
const HOST_EVIDENCE_SCAN = "host-scope-evidence-v3";

// A real case has hundreds to a few thousand host spellings. Telemetry with a new spelling or peer
// name on nearly every row would make the cached collection grow with the row count, so past this
// many spellings plus reference edges it is used once and not kept (#1881).
export const MAX_CACHED_HOST_EVIDENCE_ENTRIES = 20_000;

function smallEnoughToCache(raw: RawHostEvidence): boolean {
  let size = raw.assets.size;
  for (const names of raw.references.values()) size += names.size;
  return size <= MAX_CACHED_HOST_EVIDENCE_ENTRIES;
}

async function collectRaw(batches: AsyncIterable<ForensicEvent[]>): Promise<RawHostEvidence> {
  const raw = emptyRawHostEvidence();
  for await (const batch of batches) collectRawHostEvidence(batch, raw);
  return raw;
}

// Per-host evidence from the super-timeline. The raw per-spelling totals are cached until the rows
// change (#1881), and the alias index is applied afterwards, so a fleet refresh or an analyst merge
// never forces a rescan. The fold returns fresh sets, so the caller may mutate the result.
// Tracked, never cancelled: admission control holds the starting request's slot until the scan
// settles, while a departed caller cannot cut short a scan other callers share (#2128).
export async function loadHostEvidence(
  source: HostEvidenceSource,
  caseId: string,
  index: HostAliasIndex,
  falsePositiveIds?: ReadonlySet<string>,
): Promise<HostEvidenceMap> {
  return trackedWork(async () => {
    if (!source.memoizeScan) return aggregateHostEvidence(source, caseId, index, falsePositiveIds);
    const raw = await source.memoizeScan(caseId, HOST_EVIDENCE_SCAN, collectRaw, {
      cacheable: smallEnoughToCache,
      rows: "hostEvidence",
    });
    return foldRawHostEvidence(raw, index, falsePositiveIds);
  });
}

// The tactics this case has actually confirmed, from its findings' techniques. Clearance asks
// whether a host holds evidence capable of showing THESE.
export function caseTacticsOf(state: InvestigationState): IrisTactic[] {
  const tactics = new Set<IrisTactic>();
  for (const finding of state.findings) {
    const tactic = tacticForTechniques(finding.mitreTechniques ?? []);
    if (tactic) tactics.add(tactic);
  }
  return [...tactics];
}

// Standalone alias-index loader for callers that need canonical host resolution but not the full
// ledger (e.g. playbook derivation) — same recipe loadHostScopeLedger uses below, factored out so
// both stay in sync instead of growing their own copy.
export async function loadHostAliasIndex(
  sources: Pick<HostScopeSources, "assetOverrides" | "fleet">,
  caseId: string,
): Promise<HostAliasIndex> {
  const overrides = sources.assetOverrides ? await sources.assetOverrides.load(caseId) : null;
  const inventory = sources.fleet ? await sources.fleet.load(caseId) : { updatedAt: "", clients: [] };
  const index = buildHostAliasIndex(inventory.clients, hostMergesFromAssetIds(overrides?.merges ?? {}));
  const edited: EditedAliasIndex = overrides ? { ...index, assetEdits: overrides } : index;
  return edited;
}

/**
 * THE host list every duplicate check reads: the gate before synthesis, the merge panel, the cockpit
 * card, the status pill and the Scope & Clearance banner. The forensic timeline's hosts, plus every
 * host the super-timeline names (a short `host-a` seen in `WorkstationName=HOST-A` while the rows carry
 * `host-a.corp.example.com`). The gate used to read only the forensic hosts, so the banner showed five
 * pairs and synthesis ran straight through them.
 *
 * Only NAMES come from the super-timeline, through the cached host scan (#1881). No event text
 * reaches a prompt, so the forensic / super-timeline boundary holds. `superTimeline` is optional so
 * a caller without that store keeps the forensic-only list it always had.
 */
export async function loadDuplicateCheckHostNames(
  sources: Pick<HostScopeSources, "state"> & { superTimeline?: HostEvidenceSource },
  caseId: string,
  index: HostAliasIndex,
): Promise<string[]> {
  const forensic = sources.state.forensicHostsInOrder
    ? await sources.state.forensicHostsInOrder(caseId).then(hostNamesFromAssets)
    : await sources.state.load(caseId).then(hostNamesFromState);
  const seen = sources.superTimeline
    ? [...(await loadHostEvidence(sources.superTimeline, caseId, index)).keys()]
    : [];
  return hostNamesFromAssets([...forensic, ...seen]);
}

/**
 * The pairs still awaiting a merge decision, loaded from the case's stores.
 *
 * The pure derivation lives in hostDuplicateGate.ts; this is the store recipe that feeds it, and it
 * is here for the same reason loadHostAliasIndex is — THREE callers now need the same answer (the
 * host-duplicates route, the import-time notification, and the Now cockpit's blocker card), and
 * three hand-rolled copies of "load state, load alias index, load dismissals" is exactly how they
 * drift into disagreeing about whether a case is held.
 *
 * `dismissals` is required, not optional: without it every dismissed pair reads as pending again,
 * which would resurrect a decision the analyst has already made.
 */
export async function loadPendingHostDuplicates(
  sources: Pick<HostScopeSources, "state" | "assetOverrides" | "fleet"> & {
    superTimeline?: HostEvidenceSource;
    dismissals: { load(caseId: string): Promise<readonly HostDuplicateDismissal[]> };
  },
  caseId: string,
  opts: { signal?: AbortSignal } = {},
): Promise<NearDuplicate[]> {
  const [index, dismissals] = await Promise.all([
    loadHostAliasIndex(sources, caseId),
    sources.dismissals.load(caseId),
  ]);
  // A departed client (the panel's GET, #3531) skips the shared, memoized host scan, which never
  // takes the signal itself (#2128).
  if (opts.signal?.aborted) throw abortError();
  return pendingNearDuplicates(await loadDuplicateCheckHostNames(sources, caseId, index), index, dismissals);
}

/**
 * PANEL DISPLAY ONLY — the union of blocking (shortname-fqdn) and non-blocking (network-identity)
 * candidates. The panel paints its blocking pairs first from loadPendingHostDuplicates (GET
 * /host-duplicates/blocking, #3531). The network-identity half reads the forensic timeline's logon
 * rows through the targeted forensicLogonEvents read when the reader has it (#3546): the whole-case
 * load it replaces could take tens of seconds during an import. Both reads feed the same
 * buildHostBindingIndex the same rows in the same order, so the pairs are the same (pinned by
 * tests/analysis/hostDuplicateLogonRead.test.ts). Both halves read the same host list through
 * loadDuplicateCheckHostNames and pendingNearDuplicates, so the two answers agree on the blocking
 * pairs. NOT used by the AI-synthesis gate, the cockpit blocker card, or the AI status pill: those
 * keep calling loadPendingHostDuplicates() above, unchanged (#1163).
 */
export async function loadHostDuplicatePanelCandidates(
  sources: Pick<HostScopeSources, "state" | "assetOverrides" | "fleet"> & {
    superTimeline?: HostEvidenceSource;
    dismissals: { load(caseId: string): Promise<readonly HostDuplicateDismissal[]> };
  },
  caseId: string,
  opts: { signal?: AbortSignal } = {},
): Promise<NearDuplicate[]> {
  if (opts.signal?.aborted) throw abortError();
  const [logons, index, dismissals] = await Promise.all([
    loadForensicLogons(sources.state, caseId, opts.signal),
    loadHostAliasIndex(sources, caseId),
    sources.dismissals.load(caseId),
  ]);
  // A departed client skips the super-timeline host scan. The scan itself is shared and memoized
  // (#1881), so it never takes the signal: one caller leaving must not cancel it for the rest (#2128).
  if (opts.signal?.aborted) throw abortError();
  const hostNames = await loadDuplicateCheckHostNames(sources, caseId, index);
  const bindingIndex = buildHostBindingIndex(logons, index);
  return [
    ...pendingNearDuplicates(hostNames, index, dismissals),
    ...pendingNetworkIdentityDuplicates(hostNames, index, bindingIndex, dismissals),
  ];
}

/** The binding index's input: the targeted logon read when the reader has it, else the whole case. */
async function loadForensicLogons(
  state: HostScopeSources["state"],
  caseId: string,
  signal: AbortSignal | undefined,
): Promise<readonly ForensicEvent[]> {
  if (state.forensicLogonEvents) return state.forensicLogonEvents(caseId);
  return (await state.load(caseId, { signal })).forensicTimeline ?? [];
}

export async function loadHostScopeLedger(
  sources: HostScopeSources,
  caseId: string,
  opts: { signal?: AbortSignal } = {},
): Promise<HostScopeLedger> {
  return (await loadHostScopeView(sources, caseId, opts)).ledger;
}

/**
 * What one ledger load judged against (#3419). The decision route records it as the new decision's
 * basis, so the basis never mixes the evidence of one read with the window or tactics of another.
 */
export interface HostScopeView extends OutOfScopeView {
  ledger: HostScopeLedger;
  basisContext: { window: { start: string | null; end: string | null }; caseTactics: IrisTactic[] };
}

/**
 * The ledger plus what the forensic timeline's Hide out-of-scope toggle reads (#3344), both from ONE
 * alias index, so the toggle hides exactly the spellings the ledger folded into each host. The route
 * sends the view; reports call loadHostScopeLedger above and never see the extra fields.
 */
export async function loadHostScopeView(
  sources: HostScopeSources,
  caseId: string,
  opts: { signal?: AbortSignal } = {},
): Promise<HostScopeView> {
  const raw = await sources.state.load(caseId, { signal: opts.signal });
  const markers = sources.falsePositives ? await sources.falsePositives.load(caseId) : [];
  const state = stateWithoutFalsePositives(raw, markers);
  const window = sources.scope ? await sources.scope.load(caseId) : { start: null, end: null };
  const overrides = sources.assetOverrides ? await sources.assetOverrides.load(caseId) : null;
  const inventory = sources.fleet ? await sources.fleet.load(caseId) : { updatedAt: "", clients: [] };

  // overrides.merges is keyed by asset id, not host name — see hostMergesFromAssetIds.
  const index = buildHostAliasIndex(inventory.clients, hostMergesFromAssetIds(overrides?.merges ?? {}));
  // Checked before the shared, memoized scan, which never takes the signal (see above, #2128).
  if (opts.signal?.aborted) throw abortError();
  const evidence = await loadHostEvidence(
    sources.superTimeline,
    caseId,
    index,
    falsePositiveEventIds(markers),
  );
  // The super-timeline is never synthesized, so it rarely carries finding links (only a demoted
  // forensic copy keeps synthesis's, filtered per row in the fold, #3363). Without this overlay a
  // host with a Critical finding against it still derives as `unknown` — see overlayFindingLinks.
  overlayFindingLinks(state.forensicTimeline, index, evidence);
  // #3419: the same evidence with no false-positive mark applied — what a decision's host fingerprint
  // is judged on. The marks only touch severity, finding links and the forensic overlay, so a second
  // fold of the cached scan plus an overlay of the raw forensic rows is all it costs.
  const stableEvidence = markers.length
    ? overlayFindingLinks(
        raw.forensicTimeline,
        index,
        await loadHostEvidence(sources.superTimeline, caseId, index),
      )
    : evidence;
  // An unmarked event's link to a finding the analyst marked false positive no longer confirms the
  // host (#3364). Only the marked findings' ids are dropped, as scopeProject does for techniques.
  const live = new Set(state.findings.map((f) => f.id));
  const removed = new Set(raw.findings.map((f) => f.id).filter((id) => !live.has(id)));

  const caseTactics = caseTacticsOf(state);
  const ledger = buildHostScopeLedger({
    evidence: withoutFindingLinks(evidence, removed),
    stableEvidence,
    decisions: await sources.decisions.load(caseId),
    window,
    caseTactics,
    clients: inventory.clients,
    fleetSnapshotAt: inventory.updatedAt,
    // The same list and the same dismissals the pre-synthesis gate reads, so the banner never shows
    // a pair the gate waves through, or hides one it holds on.
    nearDuplicates: pendingNearDuplicates(
      // The raw state: a false-positive mark judges the evidence, not which machines exist.
      hostNamesFromAssets([...hostNamesFromState(raw), ...evidence.keys()]),
      index,
      sources.dismissals ? await sources.dismissals.load(caseId) : [],
    ),
    aliasIndex: index,
  });
  return { ledger, ...outOfScopeView(ledger, index), basisContext: { window, caseTactics } };
}
