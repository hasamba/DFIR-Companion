import type { ForensicEvent, InvestigationState } from "./stateTypes.js";
import type { ClockSkewRecord } from "./clockSkewStore.js";
import { alignedEpochOf } from "./clockSkew.js";
import { filterFalsePositiveEvents, type FalsePositiveMarker } from "./falsePositive.js";
import { loadDistinctBareHosts, type HostDuplicateDismissalStore } from "./hostDuplicateDismissals.js";
import { loadHostAliasIndex, type HostScopeSources } from "./hostScopeLoad.js";
import type { HostAliasIndex } from "./hostAlias.js";
import { buildContainmentSummary, type ContainmentSummary } from "./containment.js";
import type { ContainmentStore } from "./containmentStore.js";

// The store recipe behind the containment summary (#3230), shared by the containment panel route, the
// Now cockpit and the report so the three agree. The forensic timeline only (never the
// super-timeline, CLAUDE.md §7), with the analyst's false-positive marks removed and the case's clock
// alignment applied when it is on — the same reads the remediation-boundary check makes.

export interface ContainmentLoadSources {
  containment: Pick<ContainmentStore, "load">;
  falsePositives?: { peek(caseId: string): Promise<FalsePositiveMarker[]> };
  assetOverrides?: HostScopeSources["assetOverrides"];
  fleet?: HostScopeSources["fleet"];
  clockSkew?: { load(caseId: string): Promise<ClockSkewRecord> };
  dismissals?: Pick<HostDuplicateDismissalStore, "load">;
}

export async function loadAliasIndexFor(
  src: Pick<ContainmentLoadSources, "assetOverrides" | "fleet">,
  caseId: string,
): Promise<HostAliasIndex> {
  return loadHostAliasIndex(
    {
      ...(src.assetOverrides ? { assetOverrides: src.assetOverrides } : {}),
      ...(src.fleet ? { fleet: src.fleet } : {}),
    },
    caseId,
  );
}

/**
 * The summary. `state` is the full case state (with its forensic timeline) the caller has already
 * loaded; omit it for a counts-only summary with no recurrence read. `aliasIndex` may be handed in by
 * a caller that already built one.
 */
export async function loadContainmentSummary(
  src: ContainmentLoadSources,
  caseId: string,
  opts: { state?: Pick<InvestigationState, "forensicTimeline">; aliasIndex?: HostAliasIndex } = {},
): Promise<ContainmentSummary> {
  const changes = await src.containment.load(caseId);
  const aliasIndex = opts.aliasIndex ?? (await loadAliasIndexFor(src, caseId));
  if (!opts.state) return buildContainmentSummary({ changes, aliasIndex });
  const markers = src.falsePositives ? await src.falsePositives.peek(caseId) : [];
  const events: ForensicEvent[] = filterFalsePositiveEvents(opts.state.forensicTimeline, markers);
  const alignedAt = await alignmentFor(src, caseId, events);
  return buildContainmentSummary({ changes, events, aliasIndex, ...(alignedAt ? { alignedAt } : {}) });
}

async function alignmentFor(
  src: ContainmentLoadSources,
  caseId: string,
  events: readonly ForensicEvent[],
): Promise<((e: ForensicEvent) => number | undefined) | undefined> {
  if (!src.clockSkew) return undefined;
  const skew = await src.clockSkew.load(caseId).catch(() => undefined);
  if (!skew?.alignEnabled) return undefined;
  const distinct = await loadDistinctBareHosts(src.dismissals, caseId);
  return alignedEpochOf(skew, events, distinct);
}

/**
 * The report's ledger with the containment summary attached (#3230). The case state — the one costly
 * read — is loaded only when an analyst has recorded at least one containment change; a case with
 * none renders no containment block at all.
 */
export async function withContainment<L extends object>(
  ledger: L | null,
  src: ContainmentLoadSources,
  caseId: string,
  loadState: (caseId: string) => Promise<Pick<InvestigationState, "forensicTimeline">>,
): Promise<(L & { containment?: ContainmentSummary }) | null> {
  if (!ledger) return null;
  const changes = await src.containment.load(caseId);
  if (!changes.length) return ledger;
  const summary = await loadContainmentSummary(src, caseId, { state: await loadState(caseId) });
  return { ...ledger, containment: summary };
}
