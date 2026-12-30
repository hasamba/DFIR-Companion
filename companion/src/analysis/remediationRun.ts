import type { InvestigationState } from "./stateTypes.js";
import type { ForensicEvent } from "./stateTypes.js";
import type { SuperTimelineMeta } from "./superTimelineStore.js";
import type { ClockSkewRecord } from "./clockSkewStore.js";
import { effectiveOffsets, skewKeyer } from "./clockSkew.js";
import { loadDistinctBareHosts, type HostDuplicateDismissalStore } from "./hostDuplicateDismissals.js";
import { loadHostAliasIndex, type HostScopeSources } from "./hostScopeLoad.js";
import { boundaryWindow, type RemediationBoundary } from "./remediationBoundary.js";
import { HOSTS_READ_MAX, verifyBoundary, VERIFY_ROW_BUDGET, type VerifyFacts } from "./remediationVerify.js";

// The store recipe behind a verify (#969): load what the pure verify needs, capture the
// super-timeline's generation before and after the read so the receipt can say whether the
// stores moved under it, and read the super-timeline ONLY inside the window and under the row
// budget — the analyst-initiated, ephemeral read ARCHITECTURE.md allows, and nothing else.

export interface RemediationRunSources {
  state: { load(caseId: string): Promise<InvestigationState> };
  superTimeline: {
    meta(caseId: string, opts?: { hosts?: number }): Promise<SuperTimelineMeta>;
    scanWindow(
      caseId: string,
      time: { from: string; to: string },
      budget: number,
    ): AsyncGenerator<ForensicEvent>;
    cap: number;
  };
  clockSkew?: { load(caseId: string): Promise<ClockSkewRecord> };
  importMeta?: { load(caseId: string): Promise<{ lastImportedAt: string }> };
  assetOverrides?: HostScopeSources["assetOverrides"];
  fleet?: HostScopeSources["fleet"];
  dismissals?: Pick<HostDuplicateDismissalStore, "load">; // "different hosts" decisions (#3250)
}

export async function runRemediationVerify(
  src: RemediationRunSources,
  caseId: string,
  boundary: RemediationBoundary,
  now: string = new Date().toISOString(),
): Promise<VerifyFacts> {
  const before = await src.superTimeline.meta(caseId, { hosts: HOSTS_READ_MAX });
  const state = await src.state.load(caseId);
  const win = boundaryWindow(boundary, now);
  const superRows: ForensicEvent[] = [];
  let read = 0;
  for await (const e of src.superTimeline.scanWindow(
    caseId,
    { from: new Date(win.fromMs).toISOString(), to: new Date(win.toMs).toISOString() },
    VERIFY_ROW_BUDGET,
  )) {
    superRows.push(e);
    read += 1;
  }
  const after = await src.superTimeline.meta(caseId, { hosts: 0 });
  const stateAfter = await src.state.load(caseId);
  const skew = src.clockSkew ? await src.clockSkew.load(caseId).catch(() => undefined) : undefined;
  const offsets = skew?.alignEnabled ? effectiveOffsets(skew.results, skew.overrides) : undefined;
  // Offsets are keyed by machine (#3247): resolve the case's spellings over the whole timeline.
  const distinct = offsets?.size ? await loadDistinctBareHosts(src.dismissals, caseId) : undefined;
  const skewKeyOf = skewKeyer(
    stateAfter.forensicTimeline.map((e) => e.asset),
    distinct,
  );
  const meta = src.importMeta ? await src.importMeta.load(caseId).catch(() => undefined) : undefined;
  const aliasIndex = await loadHostAliasIndex(
    {
      ...(src.assetOverrides ? { assetOverrides: src.assetOverrides } : {}),
      ...(src.fleet ? { fleet: src.fleet } : {}),
    },
    caseId,
  );
  return verifyBoundary({
    boundary,
    now,
    forensic: state.forensicTimeline,
    superRows,
    superTruncated: read >= VERIFY_ROW_BUDGET,
    superMeta: {
      rows: before.rows,
      generation: before.generation,
      hosts: before.hosts,
      hostsTruncated: before.hostsTruncated,
      atCap: before.rows >= src.superTimeline.cap,
      evictedTotal: after.evictedTotal,
    },
    superMetaAfter: { rows: after.rows, generation: after.generation },
    forensicMeta: { rows: state.forensicTimeline.length, updatedAt: state.updatedAt ?? "" },
    forensicMetaAfter: {
      rows: stateAfter.forensicTimeline.length,
      updatedAt: stateAfter.updatedAt ?? "",
    },
    aliasIndex,
    ...(offsets && offsets.size ? { offsets, skewKeyOf } : {}),
    lastImportedAt: meta?.lastImportedAt ?? "",
  });
}
