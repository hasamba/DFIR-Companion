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

import { SEVERITY_RANK, type ForensicEvent, type Severity } from "./stateTypes.js";
import { trustForSources, type SourceTrustMap } from "./sourceTrust.js";
import { executionIdentity } from "./chainSignature.js";

/** The grade and origin a same-record merge must carry, or null when the group is not one. */
export function collectorRecordGrade(
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
): { severity: Severity; origin: "collector" } | null {
  const id = primary.sourceRecordId;
  if (!id || !events.every((e) => e.sourceRecordId === id)) return null;
  return events.some((e) => e.origin === "collector") ? { severity: "Info", origin: "collector" } : null;
}

// The shown row of a correlation group (mergeGroup's primary; its origin is the merged row's origin).
// Most SEVERE first — a Critical detection's wording must win over an Info row of the same fact — then
// a row that states the COMMAND LINE (#1476: only the launch's text tells the analyst what ran; a write
// and a launch never share a group, #1557), then highest TRUST (#66), then the longest description.
// #3760: on a full tie the unmarked row leads, whichever was read first. Here, not in correlate.ts, so
// the collector split below reads the same rule mergeGroup does.
export function primaryMember(events: readonly ForensicEvent[], trustMap?: SourceTrustMap): ForensicEvent {
  return [...events].sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      Number(executionIdentity(b) !== "") - Number(executionIdentity(a) !== "") ||
      trustForSources(b.sources, trustMap) - trustForSources(a.sources, trustMap) ||
      b.description.length - a.description.length ||
      Number(a.origin === "collector") - Number(b.origin === "collector"),
  )[0];
}

// #3764: a collector row joined with a DIFFERENT, unmarked Info row (a shared hash or path, or a pid
// reading that bridged one) used to win the shown row on command line, trust or length, and the merged
// row kept its mark — so the settle tagger never read the absorbed row's own text, whatever rule it
// matched. Dropping the mark instead lets the collector's own text be raised (#3760). So such a group
// splits: its marked members merge on their own (held, as before) and its unmarked members merge on
// their own (graded as they would be alone), each side grouped again so a link that ran only through
// the collector row (its hash to one row, its path to another) joins nothing. The split never depends on which side won the shown row,
// so a second pass sees two rows that split again: correlation stays idempotent.
//
// Unchanged: a same-record group (#1477, collectorRecordGrade); a group with an above-Info member (it
// wins the shown row, so the merged row is unmarked and never held); and the #3760 pair — every marked
// member an exact duplicate of an unmarked one, the unmarked copy shown — one observation read twice.
export function splitCollectorHold(
  events: readonly ForensicEvent[],
  trustMap: SourceTrustMap | undefined,
  duplicateKey: (e: ForensicEvent) => string,
): ForensicEvent[][] {
  // A reading of the same log record as a collector row is that row's observation (#1477): it stays
  // on the held side, so the record's hold is not broken by an unrelated row in the group.
  const records = new Set(
    events.flatMap((e) => (e.origin === "collector" && e.sourceRecordId ? [e.sourceRecordId] : [])),
  );
  const isHeld = (e: ForensicEvent): boolean =>
    e.origin === "collector" || (!!e.sourceRecordId && records.has(e.sourceRecordId));
  const held = events.filter(isHeld);
  const rest = events.filter((e) => !isHeld(e));
  if (!held.length || !rest.length || events.some((e) => e.severity !== "Info")) return [[...events]];
  if (collectorRecordGrade(primaryMember(events, trustMap), events)) return [[...events]];
  const restKeys = new Set(rest.map(duplicateKey));
  const readTwice = held.every((e) => restKeys.has(duplicateKey(e)));
  if (readTwice && primaryMember(events, trustMap).origin !== "collector") return [[...events]];
  return [held, rest]; // the caller groups each side again (a link only the collector row made is gone)
}
