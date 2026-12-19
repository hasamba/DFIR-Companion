// Content-based event tagger — the PURE runner. Given a set of events and a compiled ruleset, it
// reports what each rule matched and, per event, the aggregated tags / MITRE techniques / proposed
// severity. It NEVER performs I/O and NEVER mutates its inputs: applying the result to case state
// (writing tags through TagsStore, raising forensic-event severity) is the caller's job (the route
// / pipeline), so this stays trivially unit-testable and side-effect free.
//
// Invariants enforced here: MITRE is UNION-only and severity is RAISE-only (applyToForensicEvent) —
// a tagger rule can never remove a technique or downgrade a severity the AI assigned.

import type { ForensicEvent, Severity } from "./stateTypes.js";
import { createRegexTimeoutTracker } from "./guardedRegex.js";
import {
  hasFieldValue,
  matchEventGuarded,
  ruleFields,
  SEVERITIES,
  type CompiledRuleset,
} from "./taggerRules.js";
import { withClrUsageLogNote } from "./clrUsageLogNote.js";
import { capLabSetupSeverity, labSetupOf } from "./labSetupTransfer.js";
import { keepsVendorGrade } from "./vendorGrade.js";
import { createItemSliceClock, yieldSlice } from "./yieldToEventLoop.js";

/** Per-rule outcome for a run — its match count, the events it hit, and the actions it carries. */
export interface RuleMatch {
  id: string;
  description?: string;
  view?: string;
  tags: string[];
  mitre: string[];
  severity?: Severity;
  eventIds: string[];
  matched: number;
  /**
   * Long events the rule could not grade because its regex ran out of time (#3903), set only when
   * > 0. The rule did not fire on them. After GUARDED_REGEX_MAX_TIMEOUTS real timeouts its long
   * values are skipped (and counted here) for the rest of the pass; short events still run.
   */
  timedOut?: number;
}

/** Aggregated proposal for one event across every rule that matched it. */
export interface EventTagResult {
  eventId: string;
  tags: string[]; // union of matching rules' tags (order-stable, deduped)
  mitre: string[]; // union of matching rules' MITRE ids
  severity?: Severity; // the HIGHEST severity any matching rule requested (undefined if none set one)
  ruleIds: string[]; // ids of the rules that matched (drives per-tag authorship: `tagger:<id>`)
}

export interface TaggerResult {
  perRule: RuleMatch[]; // every rule, including 0-match ones (so a "Run tagger" report is complete)
  perEvent: EventTagResult[]; // only events with ≥1 match
  totalMatched: number; // number of events with ≥1 match
}

/** Rank a severity — lower index is MORE severe (Critical=0 … Info=4). */
function severityRank(s: Severity): number {
  const i = SEVERITIES.indexOf(s);
  return i === -1 ? SEVERITIES.length : i;
}

/** The more severe of `current` and `proposed`; `current` wins ties and when `proposed` is absent. */
export function raiseSeverity(current: Severity, proposed?: Severity): Severity {
  if (!proposed) return current;
  return severityRank(proposed) < severityRank(current) ? proposed : current;
}

function uniqPush(into: string[], seen: Set<string>, values: readonly string[]): void {
  for (const v of values) {
    if (!seen.has(v)) {
      seen.add(v);
      into.push(v);
    }
  }
}

/** Evaluate every rule against every event. Pure — no mutation of inputs, no I/O. */
export function runTagger(events: readonly ForensicEvent[], ruleset: CompiledRuleset): TaggerResult {
  const acc = createTaggerAccumulator(ruleset);
  acc.add(events);
  return acc.finish();
}

/** runTagger, yielding to the event loop between slices (#2716): the identical result. */
export async function runTaggerYielding(
  events: readonly ForensicEvent[],
  ruleset: CompiledRuleset,
): Promise<TaggerResult> {
  const acc = createTaggerAccumulator(ruleset);
  await acc.addYielding(events);
  return acc.finish();
}

/**
 * runTagger, one batch at a time (#1444). Per-event accumulators are built lazily so rows with no
 * match never allocate, and the rule → matched-ids lists grow only with matches — so a 900k-row
 * super-timeline fed through eventBatches() costs the matches, never the case. `sampleSize` keeps
 * the first N matched events (in match order) for the dashboard's preview list; 0 keeps none.
 */
export interface TaggerAccumulator {
  add(events: readonly ForensicEvent[]): void;
  /**
   * `add`, giving the event loop a turn about every slice budget (#2716): the same rule-major walk
   * over the same events, so every list and order `finish` reports is the one `add` would produce.
   * Do not call `add`, `addYielding` or `finish` on this accumulator until it resolves.
   */
  addYielding(events: readonly ForensicEvent[]): Promise<void>;
  finish(): TaggerResult;
  sample(): ForensicEvent[];
}

export function createTaggerAccumulator(ruleset: CompiledRuleset, sampleSize = 0): TaggerAccumulator {
  const byEvent = new Map<string, { res: EventTagResult; tagSeen: Set<string>; mitreSeen: Set<string> }>();
  const idsByRule = ruleset.rules.map((): string[] => []);
  const sample: ForensicEvent[] = [];
  // Per pass, never on the rule: the compiled ruleset is cached across loads (taggerStore.ts).
  const timeouts = createRegexTimeoutTracker();

  // One rule against one event: the whole per-pair step, shared by add and addYielding.
  const visit = (rule: CompiledRuleset["rules"][number], ruleIndex: number, event: ForensicEvent): void => {
    const key = String(ruleIndex);
    // A struck-out rule skips only its long values: a short event is always graded (#3903).
    const struck = timeouts.struckOut(key);
    const verdict = matchEventGuarded(event, rule, struck ? { skipLong: true } : undefined);
    if (verdict === "timeout") timeouts.record(key, struck);
    if (verdict !== true) return;
    idsByRule[ruleIndex].push(event.id);
    let slot = byEvent.get(event.id);
    if (!slot) {
      slot = {
        res: { eventId: event.id, tags: [], mitre: [], severity: undefined, ruleIds: [] },
        tagSeen: new Set(),
        mitreSeen: new Set(),
      };
      byEvent.set(event.id, slot);
      if (sample.length < sampleSize) sample.push(event);
    }
    uniqPush(slot.res.tags, slot.tagSeen, rule.tags);
    uniqPush(slot.res.mitre, slot.mitreSeen, rule.mitre);
    slot.res.ruleIds.push(rule.id);
    if (rule.severity) {
      slot.res.severity = slot.res.severity ? raiseSeverity(slot.res.severity, rule.severity) : rule.severity;
    }
  };

  return {
    add(events) {
      ruleset.rules.forEach((rule, ruleIndex) => {
        for (const event of events) visit(rule, ruleIndex, event);
      });
    },
    async addYielding(events) {
      // The clock is checked after every pair, matched or not, and carries across rules; it reads
      // the timer only every few cheap pairs (#3671).
      const clock = createItemSliceClock();
      for (let ruleIndex = 0; ruleIndex < ruleset.rules.length; ruleIndex++) {
        const rule = ruleset.rules[ruleIndex];
        for (const event of events) {
          visit(rule, ruleIndex, event);
          if (clock.due()) await yieldSlice(clock);
        }
      }
    },
    finish() {
      const timedOut = timeouts.counts();
      const perRule: RuleMatch[] = ruleset.rules.map((rule, ruleIndex) => {
        const slow = timedOut.get(String(ruleIndex)) ?? 0;
        return {
          id: rule.id,
          description: rule.description,
          view: rule.view,
          tags: rule.tags,
          mitre: rule.mitre,
          severity: rule.severity,
          eventIds: idsByRule[ruleIndex],
          matched: idsByRule[ruleIndex].length,
          ...(slow ? { timedOut: slow } : {}),
        };
      });
      const perEvent = [...byEvent.values()].map((s) => s.res);
      return { perRule, perEvent, totalMatched: perEvent.length };
    },
    sample: () => [...sample],
  };
}

/**
 * Per-field fill counts for a preview (#12). A valid rule on a field no scoped event fills returns
 * 0 matches and looks like "not present in this case" — Hayabusa rows, for one, keep their text in
 * `description` and carry no `message`. Fed the same batches as the accumulator, so it costs one
 * presence check per referenced field per event and holds nothing but the counts.
 */
export interface FieldCoverage {
  add(events: readonly ForensicEvent[]): void;
  counts(): Record<string, number>;
  scanned(): number;
}

export function createFieldCoverage(ruleset: CompiledRuleset): FieldCoverage {
  const fields = [...new Set(ruleset.rules.flatMap(ruleFields))];
  const counts = new Map<string, number>(fields.map((f) => [f, 0]));
  let scanned = 0;
  return {
    add(events) {
      scanned += events.length;
      for (const event of events)
        for (const f of fields) if (hasFieldValue(event, f)) counts.set(f, (counts.get(f) ?? 0) + 1);
    },
    counts: () => Object.fromEntries(counts),
    scanned: () => scanned,
  };
}

// Free-text fields whose content an importer may fold into `description` instead (Hayabusa does).
const DESCRIPTION_FALLBACK_FIELDS = new Set(["message", "commandLine"]);

/** One human line explaining a 0-match preview from its field coverage. `description` is always set. */
export function fieldCoverageHint(counts: Record<string, number>, scanned: number): string {
  if (scanned === 0) return "No events in the tagger scope";
  const empty = Object.keys(counts).filter((f) => counts[f] === 0);
  if (empty.length === 0) {
    const filled = Object.entries(counts).map(([f, n]) => `"${f}" is filled on ${n} of ${scanned} events`);
    return `${filled.join("; ")}, but no value matched the condition`;
  }
  return empty
    .map(
      (f) =>
        `0 of ${scanned} events have "${f}"${DESCRIPTION_FALLBACK_FIELDS.has(f) ? '; try "description"' : ""}`,
    )
    .join(". ");
}

/**
 * Apply an event's tagger proposal to a forensic event: raise (never lower) its severity and UNION
 * (never remove) its MITRE techniques. Returns a NEW event; the input is left untouched. Tags are
 * NOT written onto the event here — they live in TagsStore, applied by the caller. Idempotent:
 * re-applying the same result yields an equal event.
 */
export function applyToForensicEvent(input: ForensicEvent, result: EventTagResult): ForensicEvent {
  // The one rule whose meaning must reach the AI states it as a derived note (#1559).
  const event = withClrUsageLogNote(input, result.ruleIds);
  // A row the import attributed to the case's OWN collector keeps its import grade (#1477). The
  // rules that graded it Info read facts the tagger cannot see — the SYSTEM logon, the engine-written
  // script path under the collector's tool tree, the collector exe as parent — while the tagger reads
  // the retained raw message, where PersistenceSniper's `Add-Type … AdjPriv` matches the bundled
  // token-manipulation rule exactly as an intruder's would. Tags and MITRE still describe the row.
  // A row inside the host's own provisioning window keeps its capped grade too (#1529): the build
  // window is deterministic evidence the tagger cannot see, and a later manual "Run tagger" would
  // otherwise raise the provisioning-day log clear straight back to Critical.
  // A lab-setup row (#1946) may still be raised, but never above its Medium cap.
  // A vendor-graded row (a GuardDuty finding, #2361) keeps its grade AND its MITRE: vendorGrade.ts.
  if (keepsVendorGrade(event)) return event;
  const raised =
    event.origin === "collector" || event.buildTime
      ? event.severity
      : raiseSeverity(event.severity, result.severity);
  const severity = labSetupOf(event) ? capLabSetupSeverity(raised) : raised;
  const seen = new Set(event.mitreTechniques);
  const mitreTechniques = [...event.mitreTechniques];
  for (const t of result.mitre)
    if (!seen.has(t)) {
      seen.add(t);
      mitreTechniques.push(t);
    }
  if (severity === event.severity && mitreTechniques.length === event.mitreTechniques.length) {
    return event; // nothing to change — preserve identity so callers can skip the write
  }
  // Remember the import grade it raised from, so a re-import cannot drop the row back (#2182).
  const raisedFrom = severityRank(severity) < severityRank(event.severity) ? event.severity : undefined;
  const taggerRaisedFrom = event.taggerRaisedFrom ?? raisedFrom;
  return { ...event, severity, mitreTechniques, ...(taggerRaisedFrom ? { taggerRaisedFrom } : {}) };
}

/** The tagger's evaluation scope (mirrors readTaggerSettings() in taggerRun.ts). */
export type TaggerScope = "both" | "forensic" | "super";

/**
 * Select the events a tagger run/preview should evaluate for a given scope. For "both", union the
 * forensic timeline with the super timeline by id (forensic wins on overlap). Pure — no I/O.
 */
export function selectScopedEvents(
  scope: TaggerScope,
  forensic: readonly ForensicEvent[],
  superEvents: readonly ForensicEvent[],
): ForensicEvent[] {
  if (scope === "forensic") return [...forensic];
  if (scope === "super") return [...superEvents];
  const seen = new Set(forensic.map((e) => e.id));
  return [...forensic, ...superEvents.filter((e) => !seen.has(e.id))];
}

/**
 * selectScopedEvents, streamed (#1444): the same scope rule, but the super side arrives one batch
 * at a time from eventBatches() and is fed straight into the accumulator. `superBatches` is null
 * when no super-timeline store is configured — then "both" and "super" read exactly what they did
 * before: the forensic side, or nothing.
 */
export async function feedTaggerScope(
  acc: TaggerAccumulator,
  scope: TaggerScope,
  forensic: readonly ForensicEvent[],
  superBatches: AsyncIterable<readonly ForensicEvent[]> | null,
): Promise<void> {
  if (scope !== "super") acc.add(forensic);
  if (scope === "forensic" || !superBatches) return;
  const seen = scope === "both" ? new Set(forensic.map((e) => e.id)) : null;
  for await (const batch of superBatches) acc.add(seen ? batch.filter((e) => !seen.has(e.id)) : batch);
}
