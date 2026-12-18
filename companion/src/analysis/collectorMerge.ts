// Collector attribution through a correlation merge (#1477).
//
// ONE physical log record read by several parsers (correlate.ts step 0b) is one observation. If any
// parser's reading recognised it as the case's own collector at work (`origin: "collector"` —
// collectorDeployment.ts, veloDetectionNoise.ts), that holds for the record whichever reading's
// text won primary: the fact came from the engine's own fields on that record (the SYSTEM logon,
// the script path under the collector's tool tree, the collector exe as parent), not from the
// parser's wording. So the merged row keeps the Info the collector rule assigned instead of the
// worst member's grade, and keeps the origin the post-import tagger honours. Before this, a Chainsaw
// High reading of a PersistenceSniper record became primary, the Velociraptor reading's origin was
// dropped, and the row reached the forensic timeline.
//
// Only for a SAME-RECORD group: a group joined on hash / path / pid holds DIFFERENT records, and a
// collector row's grade says nothing about the others'. The aggregator strips sourceRecordId from
// any collapsed member, so a group with one absent is never same-record.

import type { ForensicEvent, Severity } from "./stateTypes.js";

/** The grade and origin a same-record merge must carry, or null when the group is not one. */
export function collectorRecordGrade(
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
): { severity: Severity; origin: "collector" } | null {
  const id = primary.sourceRecordId;
  if (!id || !events.every((e) => e.sourceRecordId === id)) return null;
  return events.some((e) => e.origin === "collector") ? { severity: "Info", origin: "collector" } : null;
}

// #3764: a collector row joined with a DIFFERENT, unmarked Info row (a shared hash or path, or a reading
// that bridged one) used to win the shown row on command line, trust or length, and the merged row kept
// its mark — so the settle tagger never read the absorbed row's own text, whatever rule it matched.
// Dropping the mark instead lets the collector's own text be raised (#3760). So such a group splits: its
// held members merge on their own (held, as before) and the rest merge on their own (graded as they
// would be alone). The caller groups each side again, so a link that ran only through the collector row
// (its hash to one row, its path to another) joins nothing. The split never depends on which side won
// the shown row, so a second pass sees two rows that split again: correlation stays idempotent.
//
// The held side is the marked rows plus another reading of the SAME observation — the same log record
// (#1477) or the same process creation (pid / command-line signature, the host+pid and command-line
// steps): a second tool's reading of the collector's own launch must not be raised on its own text.
//
// Unchanged: a group the record rule already holds (collectorRecordGrade); a group with an above-Info
// member (it wins the shown row, so the merged row is unmarked and never held); and the #3760 pair —
// every marked row an exact duplicate of an unmarked one, the unmarked copy shown.
export function splitCollectorHold(
  events: readonly ForensicEvent[],
  primaryOf: (events: readonly ForensicEvent[]) => ForensicEvent, // correlate.ts's shown-row rule
  duplicateKey: (e: ForensicEvent) => string,
): ForensicEvent[][] {
  const marked = events.filter((e) => e.origin === "collector");
  if (events.length < 2 || !marked.length || marked.length === events.length) return [[...events]];
  if (events.some((e) => e.severity !== "Info")) return [[...events]];
  const observations = new Set(marked.flatMap(observationKeys));
  const isHeld = (e: ForensicEvent): boolean =>
    e.origin === "collector" || observationKeys(e).some((k) => observations.has(k));
  const held = events.filter(isHeld);
  const rest = events.filter((e) => !isHeld(e));
  if (!rest.length) return [[...events]];
  const primary = primaryOf(events);
  if (collectorRecordGrade(primary, events)) return [[...events]];
  const restKeys = new Set(rest.map(duplicateKey));
  const readTwice = marked.every((e) => restKeys.has(duplicateKey(e)));
  if (readTwice && primary.origin !== "collector") return [[...events]];
  return [held, rest];
}

/** What ties a reading to one observation: its log record, its process id, its command-line signature. */
function observationKeys(e: ForensicEvent): string[] {
  return [
    ...(e.sourceRecordId ? [`record:${e.sourceRecordId}`] : []),
    ...(e.pid !== undefined ? [`pid:${e.pid}`] : []),
    ...(e.chainSignature ? [`chain:${e.chainSignature}`] : []),
  ];
}

// #3768: the grade and origin a merged group carries. A same-record group (above), and an all-Info group
// whose every unmarked member is another reading of a marked member's observation — exactly the group
// splitCollectorHold keeps whole as held — keeps the mark whichever member wins the shown row: a trusted
// EDR reading of the collector's own launch used to win it and drop the mark. The #3760 pair keeps
// precedence: every marked row an exact duplicate of an unmarked one, the unmarked copy shown → not held.
export function collectorHoldGrade(
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
  duplicateKey: (e: ForensicEvent) => string,
): { severity: Severity; origin: "collector" } | null {
  const record = collectorRecordGrade(primary, events);
  if (record) return record;
  const marked = events.filter((e) => e.origin === "collector");
  const unmarked = events.filter((e) => e.origin !== "collector");
  if (!marked.length || !unmarked.length || events.some((e) => e.severity !== "Info")) return null;
  const observations = new Set(marked.flatMap(observationKeys));
  if (!unmarked.every((e) => observationKeys(e).some((k) => observations.has(k)))) return null;
  const unmarkedKeys = new Set(unmarked.map(duplicateKey));
  const readTwice = marked.every((e) => unmarkedKeys.has(duplicateKey(e)));
  return readTwice && primary.origin !== "collector" ? null : { severity: "Info", origin: "collector" };
}

/**
 * The members an UNMARKED merged row may take free text from (#3768): message, command line, process and
 * parent name, deobfuscated text and chain signature describe the row that wrote them, and the settle
 * tagger reads them as the shown row's own — so a collector member's never back-fill an unmarked row.
 * A held or marked merged row reads every member. Hash, path, IPs and port are shared facts: not filtered.
 */
export function textDonors(
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
  held: boolean,
): readonly ForensicEvent[] {
  return held || primary.origin === "collector" ? events : events.filter((e) => e.origin !== "collector");
}

/** What mergeGroup reads from the collector rules: the record hold (#1477), the group hold, text donors. */
export function collectorMergeView(
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
  duplicateKey: (e: ForensicEvent) => string,
): {
  record: boolean;
  hold: { severity: Severity; origin: "collector" } | null;
  donors: readonly ForensicEvent[];
} {
  const hold = collectorHoldGrade(primary, events, duplicateKey);
  return {
    record: !!collectorRecordGrade(primary, events),
    hold,
    donors: textDonors(primary, events, !!hold),
  };
}
