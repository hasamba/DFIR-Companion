// Applying the tagger to a case: the seam shared by the manual "Run tagger" route and the
// automatic post-import hook in the pipeline. It runs the (pure) tagger over a scoped event set,
// writes the resulting tags through TagsStore (authored `tagger:<ruleId>` so they are separable from
// analyst tags and reversible), and — unless scope is super-only — returns a NEW forensic timeline
// with severity raised / MITRE unioned. Persisting the timeline is the caller's job (the route saves
// state; the pipeline folds it into the state it is already about to save).

import type { ForensicEvent } from "./stateTypes.js";
import type { NewTag, TagsStore } from "./tags.js";
import { TAGGER_AUTHOR_PREFIX } from "./superTimeline.js";
import { runTagger, applyToForensicEvent, type TaggerResult } from "./tagger.js";
import type { CompiledRuleset } from "./taggerRules.js";
import { warnLine } from "../logging/serverLogger.js";

/** Author prefix stamped on every tagger-written tag; `<ruleId>` follows. Defined in superTimeline.ts (#958). */
export { TAGGER_AUTHOR_PREFIX };

export type TaggerScope = "both" | "forensic" | "super";

export interface TaggerSettings {
  auto: boolean; // run automatically after every import
  scope: TaggerScope;
}

/** Read the tagger settings from the environment (TAGGER_AUTO / TAGGER_SCOPE). */
export function readTaggerSettings(env: NodeJS.ProcessEnv = process.env): TaggerSettings {
  const auto = (env.TAGGER_AUTO ?? "true").trim().toLowerCase();
  const rawScope = (env.TAGGER_SCOPE ?? "both").trim().toLowerCase();
  const scope: TaggerScope = rawScope === "forensic" || rawScope === "super" ? rawScope : "both";
  return { auto: auto !== "false" && auto !== "0" && auto !== "off", scope };
}

/**
 * What to evaluate: either the scoped event array (the auto-tagger's freshly imported rows, the
 * bulk sink's batch) or a TaggerResult a TaggerAccumulator already produced over a stream (#1444:
 * "Run tagger" and its replay feed the super-timeline batch by batch and hand the result over,
 * never the 900k-row array).
 */
export type TaggerInput = { events: readonly ForensicEvent[] } | { result: TaggerResult };

export type RunAndApplyParams = TaggerInput & {
  caseId: string;
  ruleset: CompiledRuleset;
  forensicTimeline: readonly ForensicEvent[]; // current forensic timeline (mapped for severity/MITRE)
  tagsStore: TagsStore;
  mutateForensic: boolean; // false when scope === "super" (raw timeline only)
  /** Hears the ids of the tags about to be created, before they are written (#3582). */
  onTagIds?: (ids: readonly string[]) => void;
};

export interface RunAndApplyResult {
  result: TaggerResult;
  forensicTimeline: ForensicEvent[]; // new array (or the same reference when nothing changed)
  tagsWritten: number; // tags actually created (idempotent adds don't recount duplicates)
  mutatedCount: number; // forensic events whose severity/MITRE changed
}

/**
 * One plain sentence per rule whose regex ran out of time in this pass (#3903): the events it names
 * were not graded by that rule, so the analyst must know. Empty when nothing timed out.
 */
export function regexTimeoutLines(result: Pick<TaggerResult, "perRule">): string[] {
  return result.perRule
    .filter((rule) => rule.timedOut)
    .map(
      (rule) =>
        `rule "${rule.id}" stopped on ${rule.timedOut} long event(s) (regex too slow) — those events were not graded by it`,
    );
}

/** The same sentences as a suffix for a run summary / activity line ("" when none). */
export function regexTimeoutSummary(result: Pick<TaggerResult, "perRule">): string {
  return regexTimeoutLines(result)
    .map((line) => `; ${line}`)
    .join("");
}

/** One server log line per rule whose regex ran out of time in this pass (#3903). */
function logRegexTimeouts(caseId: string, result: TaggerResult): void {
  for (const line of regexTimeoutLines(result)) warnLine(`[tagger] ${caseId} ${line}`);
}

/**
 * Run the ruleset over `events`, write tags, and (unless super-only) produce a mutated forensic
 * timeline. Pure except for the TagsStore writes. Idempotent: TagsStore.add dedups, and
 * applyToForensicEvent is raise-only/union-only, so a second run over the same data is a no-op.
 */
export async function runAndApplyTagger(params: RunAndApplyParams): Promise<RunAndApplyResult> {
  const { caseId, ruleset, forensicTimeline, tagsStore, mutateForensic } = params;
  const result = "result" in params ? params.result : runTagger(params.events, ruleset);
  logRegexTimeouts(caseId, result);

  // Tags per rule so each tag's author records the rule that produced it, written in ONE batch
  // (#1874). addMany() is idempotent per (target, label), so a tag two rules both apply is created
  // once (first author wins), and `tagsWritten` counts only genuinely-new tags (the "Run tagger"
  // display total).
  const inputs: NewTag[] = [];
  for (const rule of result.perRule) {
    if (!rule.matched || rule.tags.length === 0) continue;
    const author = `${TAGGER_AUTHOR_PREFIX}${rule.id}`;
    for (const eventId of rule.eventIds) {
      for (const label of rule.tags) inputs.push({ targetType: "event", targetId: eventId, label, author });
    }
  }
  const created = await tagsStore.addMany(caseId, inputs, params.onTagIds);

  // Forensic severity/MITRE mutation (never on the raw super-timeline). Map only events present in
  // the forensic timeline; applyToForensicEvent preserves identity when nothing changes.
  let mutatedCount = 0;
  let newTimeline: ForensicEvent[] = forensicTimeline as ForensicEvent[];
  if (mutateForensic && result.perEvent.length) {
    const byId = new Map(result.perEvent.map((r) => [r.eventId, r]));
    newTimeline = forensicTimeline.map((e) => {
      const r = byId.get(e.id);
      if (!r) return e;
      const next = applyToForensicEvent(e, r);
      if (next !== e) mutatedCount++;
      return next;
    });
  }

  return { result, forensicTimeline: newTimeline, tagsWritten: created.length, mutatedCount };
}
