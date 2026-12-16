import { abortError } from "../abortable.js";
import type { CaseStateReader } from "../hostScopeLoad.js";
import { buildAdversaryHintsResult } from "../adversaryHints.js";
import { loadAdversaryGroupsDataset, adversaryHintEnvOptions } from "../adversaryGroupsData.js";
import { gapOptionsFor } from "../gapHostHistory.js";
import type { HostAliasIndex } from "../hostAlias.js";
import { trackedWork } from "../pendingWork.js";
import { classifyImportYield, type ImportMetaStore, type ImportYieldWarning } from "../importMeta.js";
import {
  renderCloudCoverage,
  summarizeCloudCoverage,
  type CloudCoverageStore,
  type CloudCoverageSummary,
} from "../cloudCoverage.js";
import {
  buildKnownUnknownItems,
  renderKnownUnknowns,
  type KnownUnknownItem,
  type KnownUnknownsOptions,
} from "../knownUnknowns.js";
import { buildKnownUnknownItemsYielding } from "../knownUnknownsYielding.js";
import { loadKnownPlaybooks } from "../knownPlaybooksData.js";
import { buildPlaybookMatchResult, playbookMatchEnvOptions } from "../playbookMatch.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import { yieldToEventLoop } from "../yieldToEventLoop.js";
import { loadScopedEvents, type AiCallContext } from "./aiContext.js";

/**
 * The derived prompt blocks more than one AI call feeds into its prompt (#418).
 *
 * Extracted from AnalysisPipeline as their own module rather than filed with either consumer,
 * because that is the point of them: synthesis and hunt suggestion must see the SAME gap list, and
 * the known-unknowns panel must show the analyst the same one again. A copy in each caller is how
 * those three drift apart.
 *
 * Everything here is DEFENSIVE by construction. A block is context, not evidence — a dataset that
 * fails to load, a corrupt import-meta file or a playbook match that throws must degrade to an empty
 * string, never fail the synthesis or the hunt call that was only decorating its prompt with it.
 */

/** What a block builder needs beyond the shared AI-call seam. */
export interface PromptBlockContext extends AiCallContext {
  readonly opts: AiCallContext["opts"] & {
    importMetaStore?: ImportMetaStore;
    cloudCoverageStore?: CloudCoverageStore;
  };
}

// The STRUCTURED known-unknowns for a case (investigation-guidance #9) — the SINGLE source the
// synthesis prompt block AND the GET /cases/:id/known-unknowns panel both consume, so the model and
// the analyst provably see the same gap list. Defensive: a failure here must never break synthesis.
export function knownUnknownItems(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  yieldWarning?: ImportYieldWarning | null,
  aliasIndex?: HostAliasIndex,
): KnownUnknownItem[] {
  try {
    const hints = buildAdversaryHintsResult(state, loadAdversaryGroupsDataset(), adversaryHintEnvOptions());
    // #230: the top playbook match, so an unobserved step of a chain the case otherwise follows
    // becomes a named gap. Scored over the SCOPED events, exactly as the panel and report see them.
    const playbook = buildPlaybookMatchResult(scopedEvents, loadKnownPlaybooks(), playbookMatchEnvOptions());
    return buildKnownUnknownItems(
      state,
      scopedEvents,
      knownUnknownsOptions(state, hints, playbook, yieldWarning, aliasIndex),
    );
  } catch {
    return [];
  }
}

function knownUnknownsOptions(
  state: InvestigationState,
  hints: ReturnType<typeof buildAdversaryHintsResult>,
  playbook: ReturnType<typeof buildPlaybookMatchResult>,
  yieldWarning: ImportYieldWarning | null | undefined,
  aliasIndex: HostAliasIndex | undefined,
): KnownUnknownsOptions {
  return {
    gapOptions: gapOptionsFor(state),
    nextTechniques: hints.nextTechniques,
    playbookMatch: playbook.matches[0] ?? null,
    yieldWarning,
    aliasIndex,
  };
}

// knownUnknownItems for the panel GET (#3666): the same items, with the host ranking and the collect
// directives built in slices and a turn for the event loop between the steps, so a large case does not
// hold the server while it opens. Equally defensive: any failure, sync or async, gives [].
export async function knownUnknownItemsYielding(
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  yieldWarning?: ImportYieldWarning | null,
  aliasIndex?: HostAliasIndex,
): Promise<KnownUnknownItem[]> {
  try {
    const hints = buildAdversaryHintsResult(state, loadAdversaryGroupsDataset(), adversaryHintEnvOptions());
    await yieldToEventLoop();
    const playbook = buildPlaybookMatchResult(scopedEvents, loadKnownPlaybooks(), playbookMatchEnvOptions());
    await yieldToEventLoop();
    // `return await`, not `return`: the rejection must land in this catch, not in the caller.
    return await buildKnownUnknownItemsYielding(
      state,
      scopedEvents,
      knownUnknownsOptions(state, hints, playbook, yieldWarning, aliasIndex),
    );
  } catch {
    return [];
  }
}

// The classified source-yield warning for the LAST import (investigation-guidance #10) — a large file
// that yielded ZERO events via AI triage (the northpeak blind spot). Defensive: null when no store,
// no import-meta, or nothing anomalous.
export async function loadYieldWarning(
  ctx: PromptBlockContext,
  caseId: string,
): Promise<ImportYieldWarning | null> {
  if (!ctx.opts.importMetaStore) return null;
  try {
    return classifyImportYield(await ctx.opts.importMetaStore.load(caseId));
  } catch {
    return null;
  }
}

// Known-unknowns preamble (#165): the gaps in the story (silent windows, uncovered ATT&CK phases,
// the matched actors' likely-next techniques) so synthesis + hunts treat what's MISSING as open
// questions, not just what the evidence shows. Pure block; the offline adversary dataset is cached.
export async function knownUnknownsBlock(
  ctx: PromptBlockContext,
  state: InvestigationState,
  scopedEvents: ForensicEvent[],
  caseId: string,
  aliasIndex?: HostAliasIndex,
): Promise<string> {
  // `Number(x) || 10` would treat the STRING "0" as falsy and silently fall back to the default,
  // breaking the documented "0 = disable" — parse explicitly instead: only an unset/empty/NaN
  // value falls back; an explicit 0 is honoured.
  const raw = process.env.DFIR_SYNTH_KNOWN_UNKNOWNS_MAX;
  const parsed = raw === undefined || raw.trim() === "" ? NaN : Number(raw);
  const max = Number.isFinite(parsed) ? Math.max(0, parsed) : 10;
  return renderKnownUnknowns(
    knownUnknownItems(state, scopedEvents, await loadYieldWarning(ctx, caseId), aliasIndex),
    max,
  );
}

// Read-only: the structured evidence-gap items for a case (scope + false-positive filtered, exactly
// as synthesis sees them). Powers the "Evidence gaps" dashboard panel and the report section.
// `reader` is the GET panel's shared, read-only case-open state (routes/caseOpenState.ts, #2126).
export async function knownUnknownsForCase(
  ctx: PromptBlockContext,
  caseId: string,
  signal?: AbortSignal,
  reader: CaseStateReader = ctx.opts.stateStore,
): Promise<KnownUnknownItem[]> {
  const loaded = await reader.load(caseId, { signal });
  if (signal?.aborted) throw abortError(); // a departed client skips the scoped read (#2128)
  const { scoped } = await loadScopedEvents(ctx, caseId, loaded);
  const yieldWarning = await loadYieldWarning(ctx, caseId);
  // Tracked: a client that leaves mid-derive keeps its heavy-read slot until the derive ends.
  return trackedWork(() => knownUnknownItemsYielding(loaded, scoped, yieldWarning));
}

// Per-upload cloud coverage (#1063): the SINGLE structured source both the synthesis prompt block
// AND the GET /cases/:id/cloud-coverage panel consume, so the model and the analyst see the same
// coverage facts and the same absence caveats. Defensive: a store failure must never break synthesis.
export async function cloudCoverageSummary(
  ctx: PromptBlockContext,
  caseId: string,
): Promise<CloudCoverageSummary> {
  if (!ctx.opts.cloudCoverageStore) return { items: [], caveats: [] };
  try {
    const store = ctx.opts.cloudCoverageStore;
    const [records, everSeen] = await Promise.all([store.load(caseId), store.loadEverSeen(caseId)]);
    return summarizeCloudCoverage(records, everSeen);
  } catch {
    return { items: [], caveats: [] };
  }
}

// Cloud-coverage preamble: what each CloudTrail/GCP/Azure/M365/Workspace upload can and cannot
// answer, so synthesis never reads a missing category's silence as "nothing happened" or "not
// configured" when the export simply never carried it.
export async function cloudCoverageBlock(ctx: PromptBlockContext, caseId: string): Promise<string> {
  // `Number(x) || 10` would treat the STRING "0" as falsy and silently fall back to the default,
  // breaking the documented "0 = disable" — parse explicitly instead: only an unset/empty/NaN
  // value falls back; an explicit 0 is honoured.
  const raw = process.env.DFIR_SYNTH_CLOUD_COVERAGE_MAX;
  const parsed = raw === undefined || raw.trim() === "" ? NaN : Number(raw);
  const max = Number.isFinite(parsed) ? Math.max(0, parsed) : 10;
  return renderCloudCoverage(await cloudCoverageSummary(ctx, caseId), max);
}

// Read-only: `cloudCoverageSummary` itself is the structured source the "Cloud Coverage" dashboard
// panel and the report section read (aliased here so callers do not import a "…Summary"-named
// function for a read-only case lookup — the same exported function, both names apply).
export const cloudCoverageForCase = cloudCoverageSummary;

// Candidate-threat-actor preamble (#165), OFF by default (DFIR_SYNTH_ADVERSARY_HINTS). Feeds the
// technique-overlap hints (already shown in the report) into synthesis as LOW-CONFIDENCE candidates.
// Gated because feeding model-derived attribution back into the model is a confirmation-bias loop;
// labelled "NOT attribution". Pure + cached dataset; defensive — never breaks synthesis.
export function adversaryHintBlock(state: InvestigationState): string {
  if (!/^(1|true|on|yes)$/i.test(process.env.DFIR_SYNTH_ADVERSARY_HINTS ?? "")) return "";
  try {
    const r = buildAdversaryHintsResult(state, loadAdversaryGroupsDataset(), adversaryHintEnvOptions());
    if (!r.hints.length) return "";
    const top = r.hints
      .slice(0, 5)
      .map((h) => `${h.name} (${h.overlapCount}/${h.groupTechniqueCount} techniques)`)
      .join(", ");
    return `CANDIDATE THREAT ACTORS (technique-overlap hypothesis, NOT attribution — ${r.caveat}): ${top}\n\n`;
  } catch {
    return "";
  }
}
